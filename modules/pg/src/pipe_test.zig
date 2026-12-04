// SPDX-License-Identifier: MIT

//! The query API over an in-memory transport (`Options.dial`): the server's
//! side is fixed in advance (everything it will say, in order) and what the
//! client writes is captured. No thread and no socket, so these run in
//! single-threaded builds (wasm32) too; the scripted servers on loopback are
//! `conn_test.zig`.

const std = @import("std");
const conn = @import("conn.zig");
const tc = @import("test_config.zig");
const config = @import("config.zig");
const gss_api = @import("gss.zig");
const conninfo = @import("conninfo.zig");

const testing = std.testing;
const Writer = std.Io.Writer;

inline fn msg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

const trust_ok = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
    msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
const col_int = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
const col_text = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
const rd_id_name = msg('T', "\x00\x02" ++ "id\x00" ++ col_int ++ "name\x00" ++ col_text);
const row_1_ann = msg('D', "\x00\x02\x00\x00\x00\x011\x00\x00\x00\x03ann");
const row_2_null = msg('D', "\x00\x02\x00\x00\x00\x012\xff\xff\xff\xff");
const parsed_bound = msg('1', "") ++ msg('2', "");

/// The server's whole side as a fixed reader; the client's writes kept.
const Pipe = struct {
    gpa: std.mem.Allocator,
    server: std.Io.Reader,
    client: Writer = undefined,
    written: std.ArrayList(u8) = .empty,
    dials: usize = 0,
    /// Dials before this one fail (the address is "unreachable").
    fail_first: usize = 0,
    last_host_buf: [64]u8 = undefined,
    last_host: ?[]const u8 = null,
    closed: usize = 0,
    /// Every write from here on fails (the peer is gone).
    fail_writes: bool = false,
    /// Past the server's bytes a read fails (`error.ReadFailed`, not the
    /// end of the stream), as a socket's does when the peer resets it.
    read_fails: bool = false,
    /// With `read_fails`: the first read stops here (what follows comes
    /// with a later read).
    split: usize = 0,
    /// With `read_fails`: more offsets no read crosses (one answer per read).
    splits: []const usize = &.{},
    /// With `read_fails`: what the second and later dials read instead.
    data2: ?[]const u8 = null,
    /// What the client had written when the first read of the connection came.
    first_read_saw: ?usize = null,
    tail: Tail = undefined,

    /// The server's bytes, then a failed read; over the connection's buffer.
    const Tail = struct {
        data: []const u8,
        pos: usize = 0,
        /// No read returns bytes on both sides of this offset.
        split: usize = 0,
        /// Nor of these (ascending).
        splits: []const usize = &.{},
        r: std.Io.Reader,

        fn stream(r: *std.Io.Reader, w: *Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const t: *Tail = @fieldParentPtr("r", r);
            const p: *Pipe = @fieldParentPtr("tail", t);
            if (p.first_read_saw == null) p.first_read_saw = p.written.items.len;
            if (t.pos == t.data.len) return error.ReadFailed;
            var end = if (t.pos < t.split) t.split else t.data.len;
            for (t.splits) |sp| if (sp > t.pos) {
                end = @min(end, sp);
                break;
            };
            const n = try w.write(limit.sliceConst(t.data[t.pos..end]));
            t.pos += n;
            return n;
        }
    };

    fn init(gpa: std.mem.Allocator, server: []const u8) Pipe {
        return .{ .gpa = gpa, .server = .fixed(server) };
    }

    fn deinit(p: *Pipe) void {
        p.written.deinit(p.gpa);
    }

    fn dialer(p: *Pipe) conn.Dialer {
        return .{ .ctx = p, .dial = dial };
    }

    const vtable: conn.Transport.VTable = .{ .close = close };

    fn dial(ctx: ?*anyopaque, io: std.Io, target: conn.DialTarget, read_buffer: []u8, write_buffer: []u8) conn.DialError!conn.Transport {
        _ = io;
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.dials += 1;
        // Valid during the call only (it is the configuration's).
        p.last_host = if (target.host_name) |h| blk: {
            @memcpy(p.last_host_buf[0..h.len], h);
            break :blk p.last_host_buf[0..h.len];
        } else null;
        if (p.dials <= p.fail_first) return error.ConnectFailed;
        p.client = .{ .buffer = write_buffer, .vtable = &.{ .drain = drain } };
        if (p.read_fails) {
            const data = if (p.dials >= 2) p.data2 orelse p.server.buffer else p.server.buffer;
            p.tail = .{ .data = data, .split = p.split, .splits = p.splits, .r = .{ .vtable = &.{ .stream = Tail.stream }, .buffer = read_buffer, .seek = 0, .end = 0 } };
            return .{ .reader = &p.tail.r, .writer = &p.client, .ctx = p, .vtable = &vtable };
        }
        return .{ .reader = &p.server, .writer = &p.client, .ctx = p, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: std.Io) void {
        _ = io;
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.closed += 1;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Pipe = @fieldParentPtr("client", w);
        if (p.fail_writes) return error.WriteFailed;
        p.written.appendSlice(p.gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            p.written.appendSlice(p.gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| p.written.appendSlice(p.gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    /// The tags of every message the client sent after each startup packet
    /// (a packet starts with its length; a tagged message with a letter).
    fn sentTagsAll(p: *const Pipe, buf: []u8) []const u8 {
        const w = p.written.items;
        var i: usize = 0;
        var n: usize = 0;
        while (i + 5 <= w.len) {
            if (w[i] == 0) {
                i += std.mem.readInt(u32, w[i..][0..4], .big); // a startup packet
                continue;
            }
            buf[n] = w[i];
            n += 1;
            i += 1 + std.mem.readInt(u32, w[i + 1 ..][0..4], .big);
        }
        return buf[0..n];
    }

    /// The tags of the messages the client sent after its startup packet.
    fn sentTags(p: *const Pipe, buf: []u8) []const u8 {
        const w = p.written.items;
        var i: usize = std.mem.readInt(u32, w[0..4], .big); // the startup packet
        var n: usize = 0;
        while (i + 5 <= w.len) {
            buf[n] = w[i];
            n += 1;
            i += 1 + std.mem.readInt(u32, w[i + 1 ..][0..4], .big);
        }
        return buf[0..n];
    }
};

fn connectPipe(io: std.Io, p: *Pipe, info: []const u8) !*conn.Conn {
    var parsed = try conninfo.parse(testing.allocator, info);
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    return tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer() }, null);
}

test "over a dialed in-memory transport: rows streamed, a command's tag, a server error, Terminate on close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ msg('Z', "I") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ msg('Z', "T") ++
        msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error\x00P8\x00\x00") ++ msg('Z', "E"));
    defer p.deinit();
    const c = try connectPipe(io, &p, "host=db.example port=5432 user=u sslmode=disable hostaddr=192.0.2.1");
    try testing.expectEqualStrings("db.example", p.last_host.?);
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        try testing.expectEqualStrings("ann", (try rows.next()).?.get(1).?);
        try testing.expect((try rows.next()).?.isNull(1));
        try testing.expectEqual(@as(?conn.Row, null), try rows.next());
        try testing.expectEqual(@as(?u64, 2), rows.complete().?.rowsAffected());
    }
    try testing.expectEqualStrings("INSERT 0 1", (try c.exec("INSERT INTO t VALUES (1)", .{})).tag());
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    {
        var res = try c.simpleQuery("SELECT 1 FRM t", .{});
        defer res.deinit();
        try testing.expectError(error.ServerError, res.next());
        try testing.expectEqual(@as(?u32, 8), c.serverError().?.position());
        try testing.expectEqualStrings("SELECT 1 FRM t", c.serverError().?.query.?);
    }
    try testing.expectEqual(conn.TransactionStatus.in_error, c.transactionStatus());
    c.close();
    try testing.expectEqual(@as(usize, 1), p.closed);
    var tags: [32]u8 = undefined;
    // Parse/Bind/Describe/Execute/Sync twice, the Query, Terminate.
    try testing.expectEqualStrings("PBDESPBDESQX", p.sentTags(&tags));
}

test "over a dialed transport: a batch; the stream's end is a lost connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++
        msg('E', "SERROR\x00VERROR\x00C23505\x00Mduplicate\x00\x00") ++ msg('Z', "I") ++
        parsed_bound ++ rd_id_name ++ row_1_ann);
    defer p.deinit();
    const c = try connectPipe(io, &p, "host=127.0.0.1 user=u sslmode=disable");
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("SELECT 2", .{});
        try b.sync();
        try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
        try testing.expectEqualStrings("23505", &(try b.next()).?.server_error.sqlstate.code);
        try testing.expect((try b.next()).? == .aborted);
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        // The server's side ends here.
        try testing.expectError(error.ConnectionLost, rows.next());
    }
    try testing.expectEqual(conn.TransactionStatus.unknown, c.transactionStatus());
    try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
    c.close();
}

test "a dialer's unreachable address moves on to the next host, as a failed socket connect does" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    p.fail_first = 1;
    const c = try connectPipe(io, &p, "host=127.0.0.1,127.0.0.2 user=u sslmode=disable");
    try testing.expectEqual(@as(usize, 2), p.dials);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    try testing.expectEqualStrings("127.0.0.2", p.last_host.?);
    c.close();

    // Every address unreachable: the connect fails as with sockets.
    var q: Pipe = .init(testing.allocator, "");
    defer q.deinit();
    q.fail_first = 10;
    try testing.expectError(error.ConnectionFailed, connectPipe(io, &q, "host=127.0.0.1,127.0.0.2 user=u sslmode=disable"));
    try testing.expectEqual(@as(usize, 2), q.dials);
}

// ── hooks ────────────────────────────────────────────────────────────────────

const Hooks = struct {
    password_calls: usize = 0,
    last_host_index: usize = 99,
    fail_credentials: bool = false,
    after_calls: usize = 0,
    accept_from_host: usize = 0,
    notices: usize = 0,
    notice_code: [5]u8 = @splat(' '),
    notice_text: [64]u8 = undefined,
    notice_len: usize = 0,
    notifies: usize = 0,
    payload: [16]u8 = undefined,
    payload_len: usize = 0,
    credentials_null: bool = false,
    credentials_oom: bool = false,
    req_host: [32]u8 = undefined,
    req_host_len: usize = 0,
    req_user: [8]u8 = undefined,
    req_user_len: usize = 0,
    req_database: [8]u8 = undefined,
    req_database_len: ?usize = null,

    fn password(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: conn.Config.CredentialsRequest) conn.Config.CredentialsError!?[]u8 {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.password_calls += 1;
        h.last_host_index = req.host_index;
        const host = req.host.host orelse "";
        @memcpy(h.req_host[0..host.len], host);
        h.req_host_len = host.len;
        @memcpy(h.req_user[0..req.user.len], req.user);
        h.req_user_len = req.user.len;
        h.req_database_len = if (req.database) |d| blk: {
            @memcpy(h.req_database[0..d.len], d);
            break :blk d.len;
        } else null;
        if (h.fail_credentials) return error.CredentialsUnavailable;
        if (h.credentials_oom) return error.OutOfMemory;
        if (h.credentials_null) return null;
        return try gpa.dupe(u8, "s3cret");
    }

    fn after(ctx: ?*anyopaque, c: *conn.Conn) error{Rejected}!void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.after_calls += 1;
        if (c.host_index < h.accept_from_host) return error.Rejected;
        _ = c.exec("SET search_path TO app", .{}) catch return error.Rejected;
    }

    /// Before `accept_from_host`: a query (whose connection fails), then a
    /// rejection.
    fn afterLost(ctx: ?*anyopaque, c: *conn.Conn) error{Rejected}!void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.after_calls += 1;
        if (c.host_index < h.accept_from_host) {
            _ = c.exec("SELECT 1", .{}) catch {};
            return error.Rejected;
        }
    }

    /// Host 0 and up to `accept_from_host`: a failing query, then a rejection.
    fn afterFailing(ctx: ?*anyopaque, c: *conn.Conn) error{Rejected}!void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.after_calls += 1;
        if (c.host_index < h.accept_from_host) {
            _ = c.exec("SELECT 1/0", .{}) catch {};
            return error.Rejected;
        }
    }

    fn notice(ctx: ?*anyopaque, se: *const @import("server_error.zig").ServerError) void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.notices += 1;
        @memcpy(&h.notice_code, se.sqlstate.code[0..5]);
        var w: Writer = .fixed(&h.notice_text);
        se.write(testing.allocator, &w, .{}) catch {};
        h.notice_len = w.end;
    }

    fn notification(ctx: ?*anyopaque, pid: i32, channel: []const u8, payload: []const u8) void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        _ = pid;
        _ = channel;
        h.notifies += 1;
        @memcpy(h.payload[0..payload.len], payload);
        h.payload_len = payload.len;
    }
};

fn connectHooked(io: std.Io, p: *Pipe, info: []const u8, h: *Hooks, which: enum { credentials, after, handlers }) !*conn.Conn {
    var parsed = try conninfo.parse(testing.allocator, info);
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    var cfg = try conn.Config.fromResolved(testing.allocator, &r, .none);
    defer cfg.deinit();
    cfg.dial = p.dialer();
    switch (which) {
        .credentials => cfg.credentials = .{ .ctx = h, .password = Hooks.password },
        .after => cfg.after_connect = .{ .ctx = h, .run = Hooks.after },
        .handlers => {
            cfg.notice_handler = .{ .ctx = h, .handle = Hooks.notice };
            cfg.notification_handler = .{ .ctx = h, .handle = Hooks.notification };
        },
    }
    return conn.connect(testing.allocator, io, &cfg, null);
}

test "credentials: the password asked for each attempt is the one sent, over the configuration's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{};
    var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x03") ++ trust_ok);
    defer p.deinit();
    const c = try connectHooked(io, &p, "host=127.0.0.1 user=u password=stale sslmode=disable", &h, .credentials);
    c.close();
    try testing.expectEqual(@as(usize, 1), h.password_calls);
    try testing.expectEqual(@as(usize, 0), h.last_host_index);
    // The PasswordMessage carries the hook's password, not the stale one.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "p\x00\x00\x00\x0bs3cret\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "stale") == null);

    var q: Pipe = .init(testing.allocator, trust_ok);
    defer q.deinit();
    h.fail_credentials = true;
    try testing.expectError(error.CredentialsUnavailable, connectHooked(io, &q, "host=127.0.0.1 user=u sslmode=disable", &h, .credentials));
    try testing.expectEqual(@as(usize, 1), q.closed);
}

test "after_connect: runs on the ready connection; a rejection moves to the next host" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{ .accept_from_host = 1 };
    // Host 0 is rejected (no query); host 1 accepted after its SET.
    var p: Pipe = .init(testing.allocator, trust_ok ++ trust_ok ++
        parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I"));
    defer p.deinit();
    const c = try connectHooked(io, &p, "host=127.0.0.1,127.0.0.2 user=u sslmode=disable", &h, .after);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    try testing.expectEqual(@as(usize, 2), h.after_calls);
    c.close();
    var tags: [32]u8 = undefined;
    // Host 0: Terminate; host 1: the SET (P B D E S), then Terminate.
    try testing.expectEqualStrings("XPBDESX", p.sentTagsAll(&tags));

    var h2: Hooks = .{ .accept_from_host = 5 };
    var q: Pipe = .init(testing.allocator, trust_ok ++ trust_ok);
    defer q.deinit();
    try testing.expectError(error.AfterConnectRejected, connectHooked(io, &q, "host=127.0.0.1,127.0.0.2 user=u sslmode=disable", &h2, .after));
}

test "notice and notification handlers: a typed notice, a NOTIFY handed over instead of queued" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{};
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++
        msg('N', "SWARNING\x00VWARNING\x00C01000\x00Mcareful\x00\x00") ++ msg('A', "\x00\x00\x30\x39ch\x00hello\x00") ++
        msg('C', "SELECT 1\x00") ++ msg('Z', "I"));
    defer p.deinit();
    const c = try connectHooked(io, &p, "host=127.0.0.1 user=u sslmode=disable", &h, .handlers);
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        while (try rows.next()) |_| {}
    }
    try testing.expectEqual(@as(usize, 1), h.notices);
    try testing.expectEqualStrings("01000", &h.notice_code);
    try testing.expectEqualStrings("WARNING:  careful\n", h.notice_text[0..h.notice_len]);
    try testing.expectEqual(@as(usize, 1), h.notifies);
    try testing.expectEqualStrings("hello", h.payload[0..h.payload_len]);
    try testing.expectEqual(@as(?conn.Notification, null), try c.nextNotification());
    c.close();
}

test "Diagnostic lists every attempt: unreachable, starting up, a port out of range, connected" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, msg('E', "SFATAL\x00VFATAL\x00C57P03\x00Mthe database system is starting up\x00\x00") ++ trust_ok);
    defer p.deinit();
    p.fail_first = 1;
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4 port=5432,5432,99999,5432 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    var cfg = try conn.Config.fromResolved(testing.allocator, &r, .none);
    defer cfg.deinit();
    cfg.dial = p.dialer();
    var d: conn.Diagnostic = .{};
    const c = try conn.connect(testing.allocator, io, &cfg, &d);
    c.close();
    const A = conn.Diagnostic.Attempt;
    const got = d.attemptList();
    try testing.expectEqual(@as(usize, 4), got.len);
    try testing.expectEqual(A.Verdict.unreachable_address, got[0].outcome);
    try testing.expectEqual(@as(usize, 0), got[0].host_index);
    try testing.expect(got[0].address.? == .ip);
    try testing.expectEqual(A.Verdict.starting_up, got[1].outcome);
    try testing.expectEqualStrings("57P03", &got[1].sqlstate.?);
    try testing.expectEqual(A.Verdict.port_out_of_range, got[2].outcome);
    try testing.expectEqual(@as(?@TypeOf(got[2].address.?), null), got[2].address);
    try testing.expectEqual(A.Verdict.connected, got[3].outcome);
    try testing.expectEqual(@as(usize, 3), got[3].host_index);
    try testing.expectEqual(@as(?[5]u8, null), got[3].sqlstate);
    // The last server error is still the one a caller shows.
    try testing.expectEqualStrings("57P03", &d.sqlstate.?);
}

test "Diagnostic: the attempt that ends the connect carries its error; more than 16 are counted" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, msg('E', "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00"));
    defer p.deinit();
    p.fail_first = 20;
    var hosts: [21]conn.Config.Host = undefined;
    for (&hosts) |*h| h.* = .{ .host = "127.0.0.1" };
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer() };
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.ServerError, conn.connect(testing.allocator, io, &cfg, &d));
    try testing.expectEqual(@as(usize, 21), d.attempt_count);
    try testing.expectEqual(@as(usize, 5), d.attempts_dropped);
    try testing.expectEqual(@as(usize, 16), d.attemptList().len);
    _ = &cfg;
}

// ── edges of the query API ───────────────────────────────────────────────────

fn pipeConn(io: std.Io, p: *Pipe) !*conn.Conn {
    return connectPipe(io, p, "host=127.0.0.1 user=u sslmode=disable");
}

const ok_ready = msg('Z', "I");

test "columns keep every RowDescription field; the last row's read ends the command" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // One varchar(10) column (typmod 14) of table 16384, attribute 3, in binary.
    const rd = msg('T', "\x00\x01" ++ "v\x00" ++ "\x00\x00\x40\x00" ++ "\x00\x03" ++ "\x00\x00\x04\x13" ++
        "\xff\xff" ++ "\x00\x00\x00\x0e" ++ "\x00\x01");
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd ++ msg('D', "\x00\x01\x00\x00\x00\x02ab") ++
        msg('C', "SELECT 1\x00") ++ msg('Z', "T"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows = try c.query("SELECT v FROM t", .{ .result_formats = &.{.binary} });
    defer rows.deinit();
    const f = rows.columns()[0];
    try testing.expectEqualStrings("v", f.name);
    try testing.expectEqual(@as(u32, 16384), f.table_oid);
    try testing.expectEqual(@as(i16, 3), f.column);
    try testing.expectEqual(@as(u32, 1043), f.type_oid);
    try testing.expectEqual(@as(i16, -1), f.type_size);
    try testing.expectEqual(@as(i32, 14), f.type_modifier);
    try testing.expectEqual(@import("wire.zig").Format.binary, f.format);
    const row = (try rows.next()).?;
    try testing.expectEqual(@as(usize, 1), row.len());
    try testing.expectEqualStrings("ab", row.get(0).?);
    try testing.expectEqual(conn.TransactionStatus.active, c.transactionStatus());
    try testing.expectEqual(@as(?conn.Row, null), try rows.next());
    // ReadyForQuery is read with the end of the rows, not at deinit: the
    // transaction state is the server's at once.
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
}

test "an error after rows ends the command at once; then next() is null; a lost connection likewise" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ msg('Z', "E") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "ROLLBACK\x00") ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ row_1_ann);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var rows = try c.query("SELECT id, 1/0 FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        try testing.expectError(error.ServerError, rows.next());
        try testing.expectEqualStrings("22012", &c.serverError().?.sqlstate.code);
        try testing.expectEqual(conn.TransactionStatus.in_error, c.transactionStatus());
        try testing.expectEqual(@as(?conn.Row, null), try rows.next());
    }
    try testing.expectEqualStrings("ROLLBACK", (try c.exec("ROLLBACK", .{})).tag());
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        try testing.expectError(error.ConnectionLost, rows.next());
        try testing.expectEqual(@as(?conn.Row, null), try rows.next());
    }
}

test "a drained Rows or Results says RowsClosed, and its deinit leaves the newer call alone" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sel = msg('C', "SELECT 1\x00");
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ sel ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready ++
        rd_id_name ++ row_1_ann ++ sel ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows1 = try c.query("SELECT 1", .{});
    var rows2 = try c.query("SELECT 2", .{});
    try testing.expectError(error.RowsClosed, rows1.next());
    rows1.deinit();
    try testing.expectEqualStrings("2", (try rows2.next()).?.get(0).?);
    try testing.expectEqual(@as(?conn.Row, null), try rows2.next());
    rows2.deinit();

    var res = try c.simpleQuery("SELECT 1", .{});
    var rows3 = try c.query("SELECT 2", .{});
    try testing.expectError(error.RowsClosed, res.next());
    res.deinit();
    try testing.expectEqualStrings("2", (try rows3.next()).?.get(0).?);
    rows3.deinit();
}

test "simpleQuery and batch drain what is open first, and a Results left unread is drained too" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sel = msg('C', "SELECT 1\x00");
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready ++
        rd_id_name ++ row_1_ann ++ sel ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready ++
        parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows = try c.query("SELECT 2", .{});
    {
        var res = try c.simpleQuery("SELECT 1; SELECT 2", .{});
        defer res.deinit(); // the second statement is not read
        const r1 = (try res.next()).?;
        try testing.expectEqualStrings("ann", (try r1.next()).?.get(1).?);
    }
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    rows.deinit();
    var rows2 = try c.query("SELECT 2", .{});
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.sync();
        try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    try testing.expectError(error.RowsClosed, rows2.next());
    rows2.deinit();
}

test "simpleQuery: a statement's rows have no tag until they end; after a lost connection next() is null" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        msg('C', "INSERT 0 1\x00") ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready ++
        rd_id_name ++ row_1_ann);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var res = try c.simpleQuery("INSERT INTO t VALUES (1); SELECT id, name FROM t", .{});
        defer res.deinit();
        const r1 = (try res.next()).?;
        try testing.expectEqualStrings("INSERT 0 1", r1.complete().?.tag());
        try testing.expectEqual(@as(usize, 0), r1.columns().len);
        const r2 = (try res.next()).?;
        try testing.expectEqual(@as(usize, 2), r2.columns().len);
        try testing.expectEqual(@as(?@import("query.zig").Complete, null), r2.complete());
        _ = (try r2.next()).?;
        try testing.expectEqual(@as(?conn.Row, null), try r2.next());
        try testing.expectEqualStrings("SELECT 1", r2.complete().?.tag());
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    }
    {
        var res = try c.simpleQuery("SELECT id, name FROM t", .{});
        defer res.deinit();
        const r = (try res.next()).?;
        _ = (try r.next()).?;
        try testing.expectError(error.ConnectionLost, r.next());
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    }
}

test "refused queries send nothing, in a batch as in query; 65535 parameter types are allowed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready ++
        parsed_bound ++ msg('n', "") ++ msg('C', "SELECT 0\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    const types_max = try testing.allocator.alloc(u32, 65535);
    defer testing.allocator.free(types_max);
    @memset(types_max, 0);
    const types_over = try testing.allocator.alloc(u32, 65536);
    defer testing.allocator.free(types_over);
    @memset(types_over, 0);
    const values_over = try testing.allocator.alloc(?[]const u8, 65536);
    defer testing.allocator.free(values_over);
    @memset(values_over, null);
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try testing.expectError(error.EmbeddedNul, b.query("SELECT \x00", .{}));
        try testing.expectError(error.InvalidArgument, b.query("SELECT $1, $2", .{ .values = &.{ "1", "2", "3" }, .formats = &.{ .text, .binary } }));
        try testing.expectError(error.TooLarge, b.query("SELECT 1", .{ .types = types_over }));
        try testing.expectError(error.TooLarge, b.query("SELECT 1", .{ .values = values_over }));
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.sync();
        try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    try testing.expectError(error.TooLarge, c.query("SELECT 1", .{ .types = types_over }));
    try testing.expectError(error.TooLarge, c.query("SELECT 1", .{ .values = values_over }));
    try testing.expectEqualStrings("SELECT 0", (try c.exec("SELECT 1", .{ .types = types_max })).tag());
    c.close();
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("PBDESPBDESX", p.sentTags(&tags));
}

test "a write that fails: the call says the connection is lost, nothing is left allocated" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Larger than the write buffer: written while the request is encoded.
    const big = try testing.allocator.alloc(u8, 100_000);
    defer testing.allocator.free(big);
    @memset(big, ' ');
    inline for (.{ "query", "simple", "batch", "sync" }) |what| {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        if (comptime std.mem.eql(u8, what, "sync")) {
            var b = try c.batch(.{});
            defer b.deinit();
            try b.query("SELECT 1", .{});
            p.fail_writes = true;
            try testing.expectError(error.ConnectionLost, b.sync());
        } else {
            p.fail_writes = true;
            if (comptime std.mem.eql(u8, what, "query")) {
                try testing.expectError(error.ConnectionLost, c.query(big, .{}));
            } else if (comptime std.mem.eql(u8, what, "simple")) {
                try testing.expectError(error.ConnectionLost, c.simpleQuery(big, .{}));
            } else {
                var b = try c.batch(.{});
                defer b.deinit();
                try testing.expectError(error.ConnectionLost, b.query(big, .{}));
            }
        }
        try testing.expectEqual(conn.TransactionStatus.unknown, c.transactionStatus());
    }
}

test "a timeout beyond a year is bounded to one, not an overflow" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const forever: std.Io.Duration = .{ .nanoseconds = std.math.maxInt(i96) };
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{ .timeout = forever })).tag());
}

test "a transport without readCanceled: a failed read is a lost connection, not a cancellation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann);
    defer p.deinit();
    p.read_fails = true;
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows = try c.query("SELECT id, name FROM t", .{});
    defer rows.deinit();
    _ = (try rows.next()).?;
    try testing.expectError(error.ConnectionLost, rows.next());
}

const oom_script = trust_ok ++
    parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('A', "\x00\x00\x30\x39ch\x00hello\x00") ++ row_2_null ++
    msg('C', "SELECT 2\x00") ++ ok_ready ++
    msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error\x00P8\x00\x00") ++ ok_ready ++
    parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready;

fn apiRound(c: *conn.Conn) !void {
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        var rest = try rows.collect(c.gpa);
        rest.deinit();
    }
    {
        var res = try c.simpleQuery("SELECT 1 FRM t", .{});
        defer res.deinit();
        if (res.next()) |_| return error.TestUnexpectedResult else |e| if (e != error.ServerError) return e;
    }
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.sync();
        while (try b.next()) |_| {}
    }
}

test "the query API under failing allocations: OutOfMemory, and nothing leaked" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var i: usize = 0;
    while (true) : (i += 1) {
        var p: Pipe = .init(testing.allocator, oom_script);
        defer p.deinit();
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
        const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer() };
        const c = try conn.connect(fa.allocator(), io, &cfg, null);
        fa.fail_index = fa.alloc_index + i;
        fa.resize_fail_index = fa.resize_index + i;
        const r = apiRound(c);
        c.close();
        if (r) |_| {
            if (!fa.has_induced_failure) break;
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
        try testing.expect(i < 1000);
    }
    try testing.expect(i > 5);
}

test "replies out of order break the connection: ReadyForQuery with no result, a second RowDescription" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ ok_ready);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        try testing.expectError(error.ProtocolViolation, c.query("SELECT 1", .{}));
        try testing.expect(c.broken);
        try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++ rd_id_name);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        try testing.expectError(error.ProtocolViolation, rows.next());
        try testing.expect(c.broken);
    }
}

test "credentials: the request names the host tried; null falls back to that host's password; OutOfMemory stays itself" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{ .credentials_null = true };
    var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x03") ++ trust_ok);
    defer p.deinit();
    p.fail_first = 1;
    const hosts = [_]conn.Config.Host{ .{ .host = "127.0.0.1", .password = "p0" }, .{ .host = "127.0.0.2", .password = "p1" } };
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .database = "db", .tls = .{ .mode = .disable }, .dial = p.dialer(), .credentials = .{ .ctx = &h, .password = Hooks.password } };
    const c = try conn.connect(testing.allocator, io, &cfg, null);
    c.close();
    try testing.expectEqual(@as(usize, 1), h.password_calls);
    try testing.expectEqual(@as(usize, 1), h.last_host_index);
    try testing.expectEqualStrings("127.0.0.2", h.req_host[0..h.req_host_len]);
    try testing.expectEqualStrings("u", h.req_user[0..h.req_user_len]);
    try testing.expectEqualStrings("db", h.req_database[0..h.req_database_len.?]);
    // The hook had none: the host's own password went.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "p\x00\x00\x00\x07p1\x00") != null);

    var q: Pipe = .init(testing.allocator, trust_ok);
    defer q.deinit();
    h.credentials_oom = true;
    cfg.dial = q.dialer();
    try testing.expectError(error.OutOfMemory, conn.connect(testing.allocator, io, &cfg, null));
}

test "after_connect: a rejection after a failing query frees its error and closes that transport; Diagnostic says rejected" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{ .accept_from_host = 1 };
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ ok_ready ++ trust_ok);
    defer p.deinit();
    const hosts = [_]conn.Config.Host{ .{ .host = "127.0.0.1" }, .{ .host = "127.0.0.2" } };
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .after_connect = .{ .ctx = &h, .run = Hooks.afterFailing } };
    var d: conn.Diagnostic = .{};
    const c = try conn.connect(testing.allocator, io, &cfg, &d);
    try testing.expectEqual(@as(usize, 1), p.closed);
    try testing.expectEqual(@as(?*const @import("server_error.zig").ServerError, null), c.serverError());
    c.close();
    try testing.expectEqual(@as(usize, 2), p.closed);
    const got = d.attemptList();
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.rejected, got[0].outcome);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.connected, got[1].outcome);
}

test "Diagnostic: a read-only server for read-write is the wrong server; an unusable socket path a failed lookup" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ro = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
        msg('S', "default_transaction_read_only\x00on\x00") ++ msg('S', "in_hot_standby\x00on\x00") ++
        msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
    const rw = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
        msg('S', "default_transaction_read_only\x00off\x00") ++ msg('S', "in_hot_standby\x00off\x00") ++
        msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
    var p: Pipe = .init(testing.allocator, ro ++ rw);
    defer p.deinit();
    const long_dir = "/" ++ @as([200]u8, @splat('d'));
    const hosts = [_]conn.Config.Host{ .{ .host = long_dir }, .{ .host = "127.0.0.1" }, .{ .host = "127.0.0.2" } };
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .target_session_attrs = .read_write };
    var d: conn.Diagnostic = .{};
    const c = try conn.connect(testing.allocator, io, &cfg, &d);
    c.close();
    const got = d.attemptList();
    try testing.expectEqual(@as(usize, 3), got.len);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.lookup_failed, got[0].outcome);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.wrong_server, got[1].outcome);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.connected, got[2].outcome);
}

test "Diagnostic: the failing attempt keeps its SQLSTATE and error, with and without a concurrent Io" {
    const denied = msg('E', "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00");
    inline for (.{ std.Io.Limit.unlimited, std.Io.Limit.nothing }) |limit| {
        var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = limit });
        defer threaded.deinit();
        const io = threaded.io();
        var p: Pipe = .init(testing.allocator, denied);
        defer p.deinit();
        const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
        const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .connect_timeout = .fromSeconds(5) };
        var d: conn.Diagnostic = .{};
        try testing.expectError(error.ServerError, conn.connect(testing.allocator, io, &cfg, &d));
        // The transport is closed once.
        try testing.expectEqual(@as(usize, 1), p.closed);
        const got = d.attemptList();
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.failed, got[0].outcome);
        try testing.expectEqualStrings("28P01", &got[0].sqlstate.?);
        try testing.expectEqual(@as(?conn.Error, error.ServerError), got[0].err);
    }
}

test "the startup packet: replication when set; an empty user is no user, which the protocol refuses" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .database = "db", .replication = "database", .tls = .{ .mode = .disable }, .dial = p.dialer() };
    const c = try conn.connect(testing.allocator, io, &cfg, null);
    c.close();
    try testing.expect(std.mem.indexOf(u8, p.written.items, "replication\x00database\x00") != null);

    var q: Pipe = .init(testing.allocator, trust_ok);
    defer q.deinit();
    cfg.user = "";
    cfg.dial = q.dialer();
    try testing.expectError(error.InvalidArgument, conn.connect(testing.allocator, io, &cfg, null));
    try testing.expect(std.mem.indexOf(u8, q.written.items, "user\x00") == null);
}

test "a DataRow where the command has no rows (after NoData) breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('D', "\x00\x00"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.ProtocolViolation, c.query("INSERT INTO t VALUES (1)", .{}));
    try testing.expect(c.broken);
}

test "batch: a drained batch is closed and its deinit leaves the newer call alone; 65535 parameter types are allowed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const types_max = try testing.allocator.alloc(u32, 65535);
    defer testing.allocator.free(types_max);
    @memset(types_max, 0);
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('n', "") ++ msg('C', "SELECT 0\x00") ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var b1 = try c.batch(.{});
    try b1.query("SELECT 1", .{ .types = types_max });
    var rows = try c.query("SELECT id, name FROM t", .{});
    defer rows.deinit();
    try testing.expectError(error.RowsClosed, b1.query("SELECT 2", .{}));
    try testing.expectError(error.RowsClosed, b1.sync());
    b1.deinit();
    try testing.expectEqualStrings("ann", (try rows.next()).?.get(1).?);
}

test "batch: a broken connection refuses queries and syncs; a lost one closes the batch" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        // A row of the wrong width: broken, the batch still open.
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ msg('D', "\x00\x01\x00\x00\x00\x011"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT id, name FROM t", .{});
        try b.sync();
        const r = (try b.next()).?.rows;
        try testing.expectError(error.ProtocolViolation, r.next());
        try testing.expectError(error.ConnectionBroken, b.query("SELECT 1", .{}));
        try testing.expectError(error.ConnectionBroken, b.sync());
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT 1", .{});
        try b.sync();
        try testing.expectError(error.ConnectionLost, b.next());
        try testing.expectError(error.RowsClosed, b.query("SELECT 1", .{}));
    }
    {
        // A query queued, then the write of the next one fails: the batch's
        // next() refuses at once rather than writing its Flush.
        const big = try testing.allocator.alloc(u8, 100_000);
        defer testing.allocator.free(big);
        @memset(big, ' ');
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT 1", .{});
        p.fail_writes = true;
        try testing.expectError(error.ConnectionLost, b.query(big, .{}));
        try testing.expectError(error.ConnectionBroken, b.next());
    }
}

test "batch: a Flush goes once per new query without a sync point; each result set's tag only at its end" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sel = msg('C', "SELECT 1\x00");
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ sel ++
        parsed_bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT 1", .{});
        const r1 = (try b.next()).?.rows;
        try testing.expectEqualStrings("1", (try r1.next()).?.get(0).?);
        try testing.expectEqual(@as(?conn.Row, null), try r1.next());
        try testing.expectEqualStrings("SELECT 1", r1.complete().?.tag());
        try b.query("SELECT 2", .{});
        const r2 = (try b.next()).?.rows;
        try testing.expectEqual(@as(?@import("query.zig").Complete, null), r2.complete());
        try testing.expectEqualStrings("2", (try r2.next()).?.get(0).?);
        try testing.expectEqual(@as(?conn.Row, null), try r2.next());
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    c.close();
    var tags: [32]u8 = undefined;
    // One Flush after each query; the Sync comes from deinit.
    try testing.expectEqualStrings("PBDEHPBDEHSX", p.sentTags(&tags));
}

test "batch: a COPY is refused and breaks the connection; exec reads a SELECT's rows to its tag" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('H', "\x00\x00\x00"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("COPY t TO STDOUT", .{});
        try b.sync();
        try testing.expectError(error.CopyNotSupported, b.next());
        try testing.expect(c.broken);
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++ row_2_null ++
            msg('C', "SELECT 2\x00") ++ ok_ready);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        try testing.expectEqualStrings("SELECT 2", (try c.exec("SELECT id, name FROM t", .{})).tag());
    }
}

test "a NOTIFY taken while a query's or a batch's rows are open leaves the rows to the cursor" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const notify = msg('A', "\x00\x00\x30\x39ch\x00x\x00");
    const answer = parsed_bound ++ rd_id_name ++ row_1_ann ++ notify ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++ answer ++ answer);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        var n = (try c.nextNotification()).?;
        n.deinit(testing.allocator);
        try testing.expectEqualStrings("2", (try rows.next()).?.get(0).?);
        try testing.expectEqual(@as(?conn.Row, null), try rows.next());
    }
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT id, name FROM t", .{});
        try b.sync();
        const r = (try b.next()).?.rows;
        _ = (try r.next()).?;
        var n = (try c.nextNotification()).?;
        n.deinit(testing.allocator);
        try testing.expectEqualStrings("2", (try r.next()).?.get(0).?);
        try testing.expectEqual(@as(?conn.Row, null), try r.next());
    }
}

const n_big = 100_000;
const big_bytes: [n_big]u8 = @splat('x');

fn be32(comptime v: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    return b;
}

/// Messages larger than any read buffer: a column name, a value, an error.
const big_script = blk: {
    const col = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
    const err_head = "SERROR\x00VERROR\x00C22000\x00M";
    break :blk trust_ok ++ parsed_bound ++
        "T" ++ be32(4 + 2 + n_big + 1 + col.len) ++ "\x00\x01" ++ big_bytes ++ "\x00" ++ col ++
        "D" ++ be32(4 + 2 + 4 + n_big) ++ "\x00\x01" ++ be32(n_big) ++ big_bytes ++
        msg('C', "SELECT 1\x00") ++ ok_ready ++
        parsed_bound ++ "E" ++ be32(4 + err_head.len + n_big + 2) ++ err_head ++ big_bytes ++ "\x00\x00" ++ ok_ready;
};

fn bigRound(c: *conn.Conn) !void {
    {
        var rows = try c.query("SELECT big", .{});
        defer rows.deinit();
        while (try rows.next()) |_| {}
    }
    if (c.exec("SELECT big_error()", .{})) |_| return error.TestUnexpectedResult else |e| if (e != error.ServerError) return e;
}

test "messages larger than the read buffer under failing allocations: OutOfMemory, nothing leaked" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var i: usize = 0;
    while (true) : (i += 1) {
        var p: Pipe = .init(testing.allocator, big_script);
        defer p.deinit();
        p.read_fails = true;
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
        const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer() };
        const c = try conn.connect(fa.allocator(), io, &cfg, null);
        fa.fail_index = fa.alloc_index + i;
        fa.resize_fail_index = fa.resize_index + i;
        const r = bigRound(c);
        c.close();
        if (r) |_| {
            if (!fa.has_induced_failure) break;
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
        try testing.expect(i < 1000);
    }
}

test "connect under failing allocations: OutOfMemory, nothing leaked" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1", .password = "pw" }};
    var i: usize = 0;
    while (true) : (i += 1) {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
        const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .database = "db", .application_name = "app", .tls = .{ .mode = .disable }, .dial = p.dialer() };
        if (conn.connect(fa.allocator(), io, &cfg, null)) |c| {
            c.close();
            if (!fa.has_induced_failure) break;
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
        try testing.expect(i < 1000);
    }
}

test "batch: an error inside a result set's rows leaves the rest of the batch to next()" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++
        msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var b = try c.batch(.{});
    defer b.deinit();
    try b.query("SELECT id, 1/0 FROM t", .{});
    try b.query("INSERT INTO t VALUES (1)", .{});
    try b.sync();
    const r = (try b.next()).?.rows;
    _ = (try r.next()).?;
    try testing.expectError(error.ServerError, r.next());
    try testing.expect((try b.next()).? == .aborted);
    try testing.expect((try b.next()).? == .sync);
    try testing.expectEqual(@as(?conn.Item, null), try b.next());
}

test "batch: an error in each segment; each replaces the last, none leaks" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('E', "SERROR\x00VERROR\x00C23505\x00Mduplicate\x00\x00") ++ ok_ready ++
        parsed_bound ++ msg('E', "SERROR\x00VERROR\x00C23503\x00Mforeign key\x00\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var b = try c.batch(.{});
    defer b.deinit();
    try b.query("INSERT INTO t VALUES (1)", .{});
    try b.sync();
    try b.query("INSERT INTO u VALUES (1)", .{});
    try b.sync();
    try testing.expectEqualStrings("23505", &(try b.next()).?.server_error.sqlstate.code);
    try testing.expect((try b.next()).? == .sync);
    try testing.expectEqualStrings("23503", &(try b.next()).?.server_error.sqlstate.code);
    try testing.expect((try b.next()).? == .sync);
    try testing.expectEqual(@as(?conn.Item, null), try b.next());
}

test "the extended request: Describe of the portal, Execute without a row limit" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    _ = try c.exec("SET x = 1", .{});
    try testing.expect(std.mem.indexOf(u8, p.written.items, "D\x00\x00\x00\x06P\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "E\x00\x00\x00\x09\x00\x00\x00\x00\x00") != null);
}

test "a timeout without a concurrent Io: the read is not bounded, and the rows come" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    const script = trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, script);
    defer p.deinit();
    p.read_fails = true;
    p.split = trust_ok.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows = try c.query("SELECT id, name FROM t", .{ .timeout = .fromSeconds(5) });
    defer rows.deinit();
    try testing.expectEqualStrings("ann", (try rows.next()).?.get(1).?);
    try testing.expectEqual(@as(?conn.Row, null), try rows.next());
}

test "a timed call whose connection fails is a lost connection at once, not a timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann);
    defer p.deinit();
    p.read_fails = true;
    p.split = trust_ok.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    var rows = try c.query("SELECT id, name FROM t", .{ .timeout = .fromSeconds(3) });
    _ = (try rows.next()).?;
    try testing.expectError(error.ConnectionLost, rows.next());
    // The next call, the rows not yet released: the connection is broken.
    try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
    rows.deinit();
}

test "consumeInput's wait beyond a year is bounded to one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ msg('A', "\x00\x00\x30\x39ch\x00x\x00"));
    defer p.deinit();
    p.read_fails = true;
    p.split = trust_ok.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    try conn.libpq.consumeInput(c, std.Io.Duration.max);
    var n = (try c.nextNotification()).?;
    defer n.deinit(testing.allocator);
    try testing.expectEqualStrings("ch", n.channel);
}

test "the error's text shows its context; a notice's does not (libpq's default visibility)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{};
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ msg('N', "SNOTICE\x00VNOTICE\x00C00000\x00Mn\x00WSQL function f\x00\x00") ++
        msg('E', "SERROR\x00VERROR\x00C22012\x00Me\x00WSQL function f\x00\x00") ++ ok_ready);
    defer p.deinit();
    const c = try connectHooked(io, &p, "host=127.0.0.1 user=u sslmode=disable", &h, .handlers);
    defer c.close();
    try testing.expectError(error.ServerError, c.exec("SELECT f()", .{}));
    try testing.expectEqualStrings("NOTICE:  n\n", h.notice_text[0..h.notice_len]);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try c.serverError().?.write(testing.allocator, &out.writer, .{});
    try testing.expectEqualStrings("ERROR:  e\nCONTEXT:  SQL function f\n", out.written());
}

test "a libpq-shaped call after the query API collects its rows again" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const first = trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, first ++
        rd_id_name ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ ok_ready);
    defer p.deinit();
    // The second answer comes only when read for: a server answers after
    // the request (bytes received while idle are dropped, as libpq does).
    p.read_fails = true;
    p.split = first.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        while (try rows.next()) |_| {}
    }
    var r = try conn.libpq.exec(c, "SELECT id, name FROM t");
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.ntuples);
    try testing.expectEqualStrings("2", r.value(1, 0).?);
}

test "libpq single-row and chunked mode: partial results, the empty TUPLES_OK, then the end; set only after a send" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const answer = rd_id_name ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++ answer ++ answer);
    defer p.deinit();
    // Each answer comes only when read for (bytes received while idle are dropped).
    p.read_fails = true;
    p.split = trust_ok.len + answer.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expect(!conn.libpq.setSingleRowMode(c));
    try conn.libpq.sendQuery(c, "SELECT id, name FROM t");
    try testing.expect(conn.libpq.setSingleRowMode(c));
    for ([_][]const u8{ "1", "2" }) |id| {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.single_tuple, r.status);
        try testing.expectEqual(@as(usize, 1), r.ntuples);
        try testing.expectEqualStrings(id, r.value(0, 0).?);
    }
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.tuples_ok, r.status);
        try testing.expectEqual(@as(usize, 0), r.ntuples);
        try testing.expectEqualStrings("SELECT 2", r.command_status);
    }
    try testing.expect((try conn.libpq.getResult(c)) == null);
    // Chunks of five: one short chunk, then the TUPLES_OK.
    try conn.libpq.sendQuery(c, "SELECT id, name FROM t");
    try testing.expect(!conn.libpq.setChunkedRowsMode(c, 0));
    try testing.expect(conn.libpq.setChunkedRowsMode(c, 5));
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.tuples_chunk, r.status);
        try testing.expectEqual(@as(usize, 2), r.ntuples);
        try testing.expect(r.isNull(1, 1));
        try testing.expectEqualStrings("SELECT 2", r.command_status);
    }
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.tuples_ok, r.status);
        try testing.expectEqualStrings("", r.command_status);
    }
    try testing.expect((try conn.libpq.getResult(c)) == null);
}

test "libpq chunked mode: a chunk holds exactly its size; a size below 1 is refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const answer = rd_id_name ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++ answer);
    defer p.deinit();
    p.read_fails = true;
    p.split = trust_ok.len;
    const c = try pipeConn(io, &p);
    defer c.close();
    try conn.libpq.sendQuery(c, "SELECT id, name FROM t");
    try testing.expect(!conn.libpq.setChunkedRowsMode(c, -1));
    try testing.expect(!conn.libpq.setChunkedRowsMode(c, 0));
    try testing.expect(conn.libpq.setChunkedRowsMode(c, 2));
    // Two rows, a chunk of two: it is full, without the tag.
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.tuples_chunk, r.status);
        try testing.expectEqual(@as(usize, 2), r.ntuples);
        try testing.expectEqualStrings("", r.command_status);
    }
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.tuples_ok, r.status);
        try testing.expectEqual(@as(usize, 0), r.ntuples);
        try testing.expectEqualStrings("SELECT 2", r.command_status);
    }
    try testing.expect((try conn.libpq.getResult(c)) == null);
}

test "Diagnostic: a port that is not a number ends the connect, recorded as failed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1", .port = .invalid }};
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer() };
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.InvalidPort, conn.connect(testing.allocator, io, &cfg, &d));
    const got = d.attemptList();
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.failed, got[0].outcome);
    try testing.expectEqual(@as(?conn.Error, error.InvalidPort), got[0].err);
}

test "a host left with its connection broken mid-message: the next host's connection starts clean" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{ .accept_from_host = 1 };
    // Host 0 stops inside a message: lost, out of step. Host 1 is fine.
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ "D\x00\x00\x00\x10\x00\x01");
    defer p.deinit();
    p.read_fails = true;
    p.data2 = trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready ++ msg('A', "\x00\x00\x30\x39ch\x00x\x00");
    const hosts = [_]conn.Config.Host{ .{ .host = "127.0.0.1" }, .{ .host = "127.0.0.2" } };
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .after_connect = .{ .ctx = &h, .run = Hooks.afterLost } };
    const c = try conn.connect(testing.allocator, io, &cfg, null);
    defer c.close();
    try testing.expectEqual(@as(usize, 1), c.host_index);
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    // What came after the reply is parsed: the stream is in step.
    var n = (try c.nextNotification()).?;
    n.deinit(testing.allocator);
}

test "after the query API's command ends, an error the server sends while idle is taken as a notice" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var h: Hooks = .{};
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready ++
        msg('E', "SFATAL\x00VFATAL\x00C57P01\x00Mterminating connection due to administrator command\x00\x00"));
    defer p.deinit();
    const c = try connectHooked(io, &p, "host=127.0.0.1 user=u sslmode=disable", &h, .handlers);
    defer c.close();
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        while (try rows.next()) |_| {}
    }
    try testing.expectEqual(@as(?conn.Notification, null), try c.nextNotification());
    try testing.expectEqual(@as(usize, 1), h.notices);
    try testing.expectEqualStrings("57P01", &h.notice_code);
}

// ── prepared statements ──────────────────────────────────────────────────────

const param_int = msg('t', "\x00\x01\x00\x00\x00\x17");
const prepared = msg('1', "") ++ param_int ++ rd_id_name ++ ok_ready;
const bound = msg('2', "");

test "prepare: one round trip gives the parameter types and columns; the statement runs, then is closed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sel = msg('C', "SELECT 1\x00");
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        bound ++ rd_id_name ++ row_1_ann ++ sel ++ ok_ready ++
        bound ++ rd_id_name ++ row_2_null ++ sel ++ ok_ready ++
        msg('3', "") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    {
        var st = try c.prepare("SELECT id, name FROM t WHERE id = $1", .{});
        defer st.deinit();
        try testing.expectEqualStrings("pg_s0", st.name());
        try testing.expectEqualSlices(u32, &.{23}, st.paramTypes());
        try testing.expectEqual(@as(usize, 2), st.columns().len);
        try testing.expectEqualStrings("name", st.columns()[1].name);
        {
            var rows = try st.query(.{ .values = &.{"1"} });
            defer rows.deinit();
            try testing.expectEqualStrings("ann", (try rows.next()).?.get(1).?);
            try testing.expectEqual(@as(?conn.Row, null), try rows.next());
        }
        try testing.expectEqualStrings("SELECT 1", (try st.exec(.{ .values = &.{"2"} })).tag());
        // A prepared statement's parameter types are fixed.
        try testing.expectError(error.InvalidArgument, st.exec(.{ .values = &.{"2"}, .types = &.{23} }));
        try st.close(.{});
        try testing.expectError(error.StatementClosed, st.exec(.{ .values = &.{"3"} }));
        try st.close(.{}); // closed already: nothing sent
    }
    c.close();
    var tags: [32]u8 = undefined;
    // Parse + Describe statement + Sync; Bind/Describe/Execute/Sync twice; Close + Sync; Terminate.
    try testing.expectEqualStrings("PDSBDESBDESCSX", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "P\x00\x00\x00\x31pg_s0\x00SELECT id, name FROM t WHERE id = $1\x00\x00\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "D\x00\x00\x00\x0bSpg_s0\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "C\x00\x00\x00\x0bSpg_s0\x00") != null);
}

test "prepare: a server error is the call's; names are not reused; DEALLOCATE ALL makes statements stale" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error\x00P8\x00\x00") ++ ok_ready ++
        msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready ++
        parsed_bound ++ msg('n', "") ++ msg('C', "DEALLOCATE ALL\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.ServerError, c.prepare("SELECT 1 FRM t", .{}));
    try testing.expectEqualStrings("42601", &c.serverError().?.sqlstate.code);
    var st = try c.prepare("SET x = 1", .{});
    defer st.deinit();
    try testing.expectEqualStrings("pg_s1", st.name());
    try testing.expectEqual(@as(usize, 0), st.paramTypes().len);
    try testing.expectEqual(@as(usize, 0), st.columns().len);
    _ = try c.exec("DEALLOCATE ALL", .{});
    try testing.expectError(error.StatementClosed, st.exec(.{}));
    // Stale: closing it sends nothing.
    try st.close(.{});
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("PDSPDSPBDES", p.sentTags(&tags));
}

test "batch: a prepared statement queued beside a query" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare("SELECT id, name FROM t WHERE id = $1", .{});
    defer st.deinit();
    var b = try c.batch(.{});
    defer b.deinit();
    try b.queryStatement(&st, .{ .values = &.{"1"} });
    try b.query("INSERT INTO t VALUES (2)", .{});
    try b.sync();
    const r = (try b.next()).?.rows;
    try testing.expectEqualStrings("ann", (try r.next()).?.get(1).?);
    try testing.expectEqual(@as(?conn.Row, null), try r.next());
    try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
    try testing.expect((try b.next()).? == .sync);
    try testing.expectEqual(@as(?conn.Item, null), try b.next());
}

// ── exec modes and the statement cache ───────────────────────────────────────

fn connectMode(io: std.Io, p: *Pipe, mode: conn.Config.ExecMode, capacity: usize) !*conn.Conn {
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .exec_mode = mode, .statement_cache_capacity = capacity };
    return conn.connect(testing.allocator, io, &cfg, null);
}

const set_done = msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready;

test "cache_statement: prepared once per SQL text, then Bind/Execute only; the least recently used is closed with the next prepare" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++
        desc_none ++ bound ++ set_done ++ // A: prepared, run
        bound ++ set_done ++ // A again: Bind only
        desc_none ++ bound ++ set_done ++ // B
        msg('3', "") ++ desc_none ++ bound ++ set_done); // C: A (least recent) closed first
    defer p.deinit();
    const c = try connectMode(io, &p, .cache_statement, 2);
    _ = try c.exec("SET a = 1", .{});
    _ = try c.exec("SET a = 1", .{});
    _ = try c.exec("SET b = 1", .{});
    _ = try c.exec("SET c = 1", .{});
    c.close();
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSBDESBDESPDSBDESCPDSBDESX", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "C\x00\x00\x00\x0bSpg_s0\x00") != null);
}

test "cache_statement: a changed plan (0A000) drops the entry; the next call prepares again and closes the old one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_rows = msg('1', "") ++ msg('t', "\x00\x00") ++ rd_id_name ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++
        desc_rows ++ bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready ++
        msg('E', "SERROR\x00VERROR\x00C0A000\x00Mcached plan must not change result type\x00\x00") ++ ok_ready ++
        msg('3', "") ++ desc_rows ++ bound ++ rd_id_name ++ row_2_null ++ msg('C', "SELECT 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try connectMode(io, &p, .cache_statement, 8);
    defer c.close();
    try testing.expectEqualStrings("SELECT 1", (try c.exec("SELECT * FROM t", .{})).tag());
    try testing.expectError(error.ServerError, c.exec("SELECT * FROM t", .{}));
    try testing.expectEqualStrings("0A000", &c.serverError().?.sqlstate.code);
    try testing.expectEqualStrings("SELECT 1", (try c.exec("SELECT * FROM t", .{})).tag());
    try testing.expect(std.mem.indexOf(u8, p.written.items, "C\x00\x00\x00\x0bSpg_s0\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "P\x00\x00\x00\x1cpg_s1\x00SELECT * FROM t\x00\x00\x00") != null);
}

test "cache_statement after DISCARD ALL prepares again; capacity 0 is describe_exec" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++
            desc_none ++ bound ++ set_done ++
            parsed_bound ++ msg('n', "") ++ msg('C', "DISCARD ALL\x00") ++ ok_ready ++
            desc_none ++ bound ++ set_done);
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 8);
        _ = try c.exec("SET a = 1", .{});
        _ = try c.exec("DISCARD ALL", .{ .mode = .exec });
        _ = try c.exec("SET a = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        // No Close after DISCARD ALL: the server dropped them all.
        try testing.expectEqualStrings("PDSBDESPBDESPDSBDESX", p.sentTags(&tags));
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ desc_none ++ bound ++ set_done ++ desc_none ++ bound ++ set_done);
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 0);
        _ = try c.exec("SET a = 1", .{});
        _ = try c.exec("SET a = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        try testing.expectEqualStrings("PDSBDESPDSBDESX", p.sentTags(&tags));
        // The unnamed statement.
        try testing.expect(std.mem.indexOf(u8, p.written.items, "P\x00\x00\x00\x11\x00SET a = 1\x00\x00\x00") != null);
    }
}

test "cache_describe parses the unnamed statement with the types found once; simple sends a Query, its arguments as literals" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        msg('1', "") ++ param_int ++ msg('n', "") ++ ok_ready ++ bound ++ set_done ++
        parsed_bound ++ set_done ++
        msg('C', "SET\x00") ++ ok_ready ++
        msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try connectMode(io, &p, .cache_describe, 8);
    defer c.close();
    _ = try c.exec("SET a = $1", .{ .values = &.{"1"} });
    _ = try c.exec("SET a = $1", .{ .values = &.{"2"} });
    try testing.expectEqualStrings("SET", (try c.exec("SET a = 3", .{ .mode = .simple })).tag());
    try testing.expectEqualStrings("SET", (try c.exec("SET a = $1 -- '$1'", .{ .mode = .simple, .values = &.{"it's"} })).tag());
    // Refused before anything is sent: a binary argument, types, a
    // placeholder without an argument, an argument without a placeholder,
    // text that is not UTF-8.
    try testing.expectError(error.InvalidArgument, c.exec("SET a = $1", .{ .mode = .simple, .values = &.{"\x00\x01"}, .formats = &.{.binary} }));
    try testing.expectError(error.InvalidArgument, c.exec("SET a = $1", .{ .mode = .simple, .values = &.{"1"}, .types = &.{23} }));
    try testing.expectError(error.InvalidArgument, c.exec("SET a = $2", .{ .mode = .simple, .values = &.{"1"} }));
    try testing.expectError(error.InvalidArgument, c.exec("SET a = 1", .{ .mode = .simple, .values = &.{"1"} }));
    try testing.expectError(error.InvalidArgument, c.exec("SET a = $1", .{ .mode = .simple, .values = &.{"\xc3"} }));
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSBDESPBDESQQ", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "Q\x00\x00\x00\x1eSET a =  'it''s'  -- '$1'\x00") != null);
    // The second Parse carries the type found (int4).
    try testing.expect(std.mem.indexOf(u8, p.written.items, "P\x00\x00\x00\x16\x00SET a = $1\x00\x00\x01\x00\x00\x00\x17") != null);
}

test "result formats per column: the Bind carries one format code per column, for a query and a statement" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const col_bin = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x01";
    const col_txt = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
    const rd_mixed = msg('T', "\x00\x02" ++ "id\x00" ++ col_bin ++ "name\x00" ++ col_txt);
    const row = msg('D', "\x00\x02\x00\x00\x00\x04\x00\x00\x00\x07\x00\x00\x00\x03ann");
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_mixed ++ row ++ msg('C', "SELECT 1\x00") ++ ok_ready ++
        msg('1', "") ++ msg('t', "\x00\x00") ++ rd_id_name ++ ok_ready ++
        bound ++ rd_mixed ++ row ++ msg('C', "SELECT 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const formats: []const @import("wire.zig").Format = &.{ .binary, .text };
    {
        var rows = try c.query("SELECT id, name FROM t", .{ .result_formats = formats });
        defer rows.deinit();
        try testing.expectEqual(@import("wire.zig").Format.binary, rows.columns()[0].format);
        try testing.expectEqual(@import("wire.zig").Format.text, rows.columns()[1].format);
        const r = (try rows.next()).?;
        try testing.expectEqualSlices(u8, "\x00\x00\x00\x07", r.get(0).?);
        try testing.expectEqualStrings("ann", r.get(1).?);
    }
    var st = try c.prepare("SELECT id, name FROM t", .{});
    defer st.deinit();
    {
        var rows = try st.query(.{ .result_formats = formats });
        defer rows.deinit();
        try testing.expectEqualSlices(u8, "\x00\x00\x00\x07", (try rows.next()).?.get(0).?);
    }
    // Bind: no parameter formats, no values, two result formats (binary, text).
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, p.written.items, "\x00\x00\x00\x00\x00\x02\x00\x01\x00\x00"));
}

test "prepare: a DataRow in answer to the Describe breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The rest of the reply is well formed: the row alone must break it.
    var p: Pipe = .init(testing.allocator, trust_ok ++ msg('1', "") ++ msg('t', "\x00\x00") ++ rd_id_name ++ row_1_ann ++
        msg('C', "SELECT 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.ProtocolViolation, c.prepare("SELECT id, name FROM t", .{}));
    try testing.expect(c.broken);
    try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
}

// ── P2.1 mutation wave ───────────────────────────────────────────────────────

const st_sql = "SELECT id, name FROM t WHERE id = $1";
const sel1 = msg('C', "SELECT 1\x00");
const rows_reply = rd_id_name ++ row_1_ann ++ sel1 ++ ok_ready;

test "a Statement: named on the wire, its error keeps no query text, its calls drain open rows first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        parsed_bound ++ rows_reply ++ // c.query, left unread
        bound ++ rows_reply ++ // st.query
        msg('E', "SERROR\x00VERROR\x00C22P02\x00Minvalid input syntax\x00P8\x00\x00") ++ ok_ready ++ // st.exec
        parsed_bound ++ rows_reply ++ // c.query, left unread
        msg('3', "") ++ ok_ready); // st.close
    defer p.deinit();
    const c = try pipeConn(io, &p);
    {
        var st = try c.prepare(st_sql, .{ .types = &.{23} });
        defer st.deinit();
        var rows = try c.query("SELECT 1", .{});
        {
            var r = try st.query(.{ .values = &.{"1"} });
            defer r.deinit();
            try testing.expectEqualStrings("ann", (try r.next()).?.get(1).?);
        }
        try testing.expectError(error.RowsClosed, rows.next());
        rows.deinit();
        try testing.expectError(error.ServerError, st.exec(.{ .values = &.{"x"} }));
        // As PQexecPrepared: no statement text for the error's position.
        try testing.expectEqual(@as(?[]u8, null), c.serverError().?.query);
        try testing.expectError(error.InvalidArgument, st.query(.{ .values = &.{ "1", "2" }, .formats = &.{ .text, .binary, .text } }));
        var rows3 = try c.query("SELECT 1", .{});
        try st.close(.{});
        try testing.expectError(error.RowsClosed, rows3.next());
        rows3.deinit();
    }
    c.close();
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSPBDESBDESBDESPBDESCSX", p.sentTags(&tags));
    // Parse (with its one type), Describe, two Binds, Close: each names the statement.
    try testing.expectEqual(@as(usize, 5), std.mem.count(u8, p.written.items, "pg_s0\x00"));
    try testing.expect(std.mem.indexOf(u8, p.written.items, st_sql ++ "\x00\x00\x01\x00\x00\x00\x17") != null);
}

test "Statement.close: a server error is the call's; a statement on a broken connection is refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        msg('E', "SERROR\x00VERROR\x00C25P02\x00Mcurrent transaction is aborted\x00\x00") ++ msg('Z', "E") ++
        parsed_bound ++ rd_id_name ++ msg('D', "\x00\x01\x00\x00\x00\x011"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare(st_sql, .{});
    defer st.deinit();
    try testing.expectError(error.ServerError, st.close(.{}));
    try testing.expectEqualStrings("25P02", &c.serverError().?.sqlstate.code);
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        try testing.expectError(error.ProtocolViolation, rows.next());
    }
    try testing.expectError(error.ConnectionBroken, st.query(.{ .values = &.{"1"} }));
    try testing.expectError(error.ConnectionBroken, c.prepare(st_sql, .{}));
}

test "batch: queryStatement refuses types, bad formats and closed or stale statements; a Flush per new statement run" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++ prepared ++
        bound ++ rd_id_name ++ row_1_ann ++ sel1 ++ // after a Flush
        bound ++ rd_id_name ++ row_1_ann ++ sel1 ++ // after a Flush
        ok_ready ++ // deinit's sync
        msg('3', "") ++ ok_ready ++ // st.close
        parsed_bound ++ msg('n', "") ++ msg('C', "DEALLOCATE ALL\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare(st_sql, .{});
    defer st.deinit();
    var st2 = try c.prepare(st_sql, .{});
    defer st2.deinit();
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try testing.expectError(error.InvalidArgument, b.queryStatement(&st, .{ .values = &.{"1"}, .types = &.{23} }));
        try testing.expectError(error.InvalidArgument, b.queryStatement(&st, .{ .values = &.{"1"}, .formats = &.{ .text, .text } }));
        for (0..2) |_| {
            try b.queryStatement(&st, .{ .values = &.{"1"} });
            const r = (try b.next()).?.rows;
            try testing.expectEqualStrings("ann", (try r.next()).?.get(1).?);
            try testing.expectEqual(@as(?conn.Row, null), try r.next());
        }
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    try st.close(.{});
    _ = try c.exec("DEALLOCATE ALL", .{});
    var b = try c.batch(.{});
    defer b.deinit();
    try testing.expectError(error.StatementClosed, b.queryStatement(&st, .{ .values = &.{"1"} }));
    try testing.expectError(error.StatementClosed, b.queryStatement(&st2, .{ .values = &.{"1"} }));
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSPDSBDEHBDEHSCSPBDES", p.sentTags(&tags));
    // Each Bind names pg_s0.
    try testing.expectEqual(@as(usize, 5), std.mem.count(u8, p.written.items, "pg_s0\x00"));
}

test "DEALLOCATE of one statement and DISCARD TEMP leave the prepared statements usable" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        parsed_bound ++ msg('n', "") ++ msg('C', "DEALLOCATE\x00") ++ ok_ready ++
        parsed_bound ++ msg('n', "") ++ msg('C', "DISCARD TEMP\x00") ++ ok_ready ++
        bound ++ rows_reply);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare(st_sql, .{});
    defer st.deinit();
    _ = try c.exec("DEALLOCATE other", .{});
    _ = try c.exec("DISCARD TEMP", .{});
    try testing.expectEqualStrings("SELECT 1", (try st.exec(.{ .values = &.{"1"} })).tag());
}

test "exec modes: simple refuses unused arguments, types, formats that do not match and binary results; describe_exec binds the unnamed statement it described" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc = msg('1', "") ++ param_int ++ rd_id_name ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++
        desc ++ bound ++ rows_reply ++
        desc ++ bound ++ msg('E', "SERROR\x00VERROR\x00C22P02\x00Minvalid input syntax\x00P34\x00\x00") ++ ok_ready);
    defer p.deinit();
    const c = try connectMode(io, &p, .describe_exec, 8);
    defer c.close();
    const S = conn.Config.ExecMode.simple;
    try testing.expectError(error.InvalidArgument, c.exec("SELECT 1", .{ .mode = S, .values = &.{"1"} }));
    try testing.expectError(error.InvalidArgument, c.exec("SELECT 1", .{ .mode = S, .types = &.{23} }));
    try testing.expectError(error.InvalidArgument, c.exec("SELECT 1", .{ .mode = S, .formats = &.{.text} }));
    try testing.expectError(error.InvalidArgument, c.exec("SELECT 1", .{ .mode = S, .result_formats = &.{.binary} }));
    try testing.expectEqualStrings("SELECT 1", (try c.exec(st_sql, .{ .values = &.{"1"}, .types = &.{23} })).tag());
    try testing.expectError(error.ServerError, c.exec(st_sql, .{ .values = &.{"x"}, .types = &.{23} }));
    // The text an error position refers to is the caller's statement.
    try testing.expectEqualStrings(st_sql, c.serverError().?.query.?);
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSBDESPDSBDES", p.sentTags(&tags));
    // The Parse carries the given type.
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, p.written.items, "\x00" ++ st_sql ++ "\x00\x00\x01\x00\x00\x00\x17"));
}

test "cache_statement: least recently used out, types kept for the prepare, the error's query text, the named statement bound" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
    const close_ok = msg('3', "");
    var p: Pipe = .init(testing.allocator, trust_ok ++
        desc_none ++ bound ++ set_done ++ // A miss (pg_s0)
        desc_none ++ bound ++ set_done ++ // B miss (pg_s1)
        bound ++ set_done ++ // A hit
        close_ok ++ desc_none ++ bound ++ set_done ++ // C miss (pg_s2), B closed
        bound ++ set_done ++ // A hit
        close_ok ++ desc_none ++ bound ++ msg('E', "SERROR\x00VERROR\x00C22P02\x00Mbad\x00P9\x00\x00") ++ ok_ready); // D miss (pg_s3), C closed
    defer p.deinit();
    const c = try connectMode(io, &p, .cache_statement, 2);
    _ = try c.exec("SET a = 1", .{});
    _ = try c.exec("SET b = 1", .{});
    _ = try c.exec("SET a = 1", .{});
    _ = try c.exec("SET c = 1", .{});
    _ = try c.exec("SET a = 1", .{});
    try testing.expectError(error.ServerError, c.exec("SET d = $1", .{ .values = &.{"x"}, .types = &.{23} }));
    try testing.expectEqualStrings("SET d = $1", c.serverError().?.query.?);
    c.close();
    var tags: [64]u8 = undefined;
    try testing.expectEqualStrings("PDSBDESPDSBDESBDESCPDSBDESBDESCPDSBDESX", p.sentTags(&tags));
    const w = p.written.items;
    try testing.expect(std.mem.indexOf(u8, w, "C\x00\x00\x00\x0bSpg_s1\x00") != null);
    try testing.expect(std.mem.indexOf(u8, w, "C\x00\x00\x00\x0bSpg_s2\x00") != null);
    // pg_s0: Parse, Describe, three Binds; pg_s2: Parse, Describe, Bind, Close.
    try testing.expectEqual(@as(usize, 5), std.mem.count(u8, w, "pg_s0\x00"));
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, w, "pg_s2\x00"));
    try testing.expect(std.mem.indexOf(u8, w, "pg_s3\x00SET d = $1\x00\x00\x01\x00\x00\x00\x17") != null);
}

test "a changed plan drops that entry only (cache_statement and cache_describe); its statement is closed once" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
    const plan = msg('E', "SERROR\x00VERROR\x00C0A000\x00Mcached plan must not change result type\x00\x00") ++ ok_ready;
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++
            desc_none ++ bound ++ set_done ++ // A
            desc_none ++ bound ++ set_done ++ // B
            bound ++ plan ++ // B: 0A000
            bound ++ set_done ++ // A hit
            msg('3', "") ++ desc_none ++ bound ++ set_done ++ // B again, the old one closed
            desc_none ++ bound ++ set_done); // C: no close any more
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 8);
        _ = try c.exec("SET a = 1", .{});
        _ = try c.exec("SET b = 1", .{});
        try testing.expectError(error.ServerError, c.exec("SET b = 1", .{}));
        _ = try c.exec("SET a = 1", .{});
        _ = try c.exec("SET b = 1", .{});
        _ = try c.exec("SET c = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        try testing.expectEqualStrings("PDSBDESPDSBDESBDESBDESCPDSBDESPDSBDESX", p.sentTags(&tags));
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++
            desc_none ++ bound ++ set_done ++ // miss
            parsed_bound ++ plan ++ // hit: 0A000
            desc_none ++ bound ++ set_done); // described again
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_describe, 8);
        _ = try c.exec("SET a = 1", .{});
        try testing.expectError(error.ServerError, c.exec("SET a = 1", .{}));
        _ = try c.exec("SET a = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        try testing.expectEqualStrings("PDSBDESPBDESPDSBDESX", p.sentTags(&tags));
        // The description cache parses the unnamed statement.
        try testing.expectEqual(@as(usize, 0), std.mem.count(u8, p.written.items, "pg_s"));
    }
}

test "prepare and statement runs: open rows drained first, 65535 types allowed, a failed write leaves nothing allocated" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const types_max = try testing.allocator.alloc(u32, 65535);
    defer testing.allocator.free(types_max);
    @memset(types_max, 0);
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ rows_reply ++ prepared ++ bound ++ rows_reply ++
            parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready ++ msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var rows = try c.query("SELECT 1", .{});
        var st = try c.prepare(st_sql, .{});
        defer st.deinit();
        try testing.expectError(error.RowsClosed, rows.next());
        rows.deinit();
        var r = try st.query(.{ .values = &.{"1"} }); // left unread
        try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
        try testing.expectError(error.RowsClosed, r.next());
        r.deinit();
        var big = try c.prepare("SELECT 1", .{ .types = types_max });
        big.deinit();
    }
    {
        const big = try testing.allocator.alloc(u8, 100_000);
        defer testing.allocator.free(big);
        @memset(big, ' ');
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        p.fail_writes = true;
        try testing.expectError(error.ConnectionLost, c.prepare(big, .{}));
    }
    {
        const big = try testing.allocator.alloc(u8, 100_000);
        defer testing.allocator.free(big);
        @memset(big, 'v');
        const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
        var p: Pipe = .init(testing.allocator, trust_ok ++ desc_none ++ bound ++ set_done);
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 8);
        defer c.close();
        _ = try c.exec("SET a = $1", .{ .values = &.{"1"} });
        p.fail_writes = true;
        try testing.expectError(error.ConnectionLost, c.exec("SET a = $1", .{ .values = &.{big} }));
    }
}

test "prepare: a result set where ParseComplete belongs breaks the connection, with or without rows" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ rd_id_name ++ row_1_ann ++ sel1, rd_id_name ++ sel1 }) |reply| {
        var p: Pipe = .init(testing.allocator, trust_ok ++ reply ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready);
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        try testing.expectError(error.ProtocolViolation, c.prepare(st_sql, .{}));
        try testing.expect(c.broken);
    }
}

test "a closed statement is refused by a batch; close on a broken connection says so" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++ prepared ++ msg('3', "") ++ ok_ready ++
        parsed_bound ++ rd_id_name ++ msg('D', "\x00\x01\x00\x00\x00\x011"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare(st_sql, .{});
    defer st.deinit();
    var st2 = try c.prepare(st_sql, .{});
    defer st2.deinit();
    try st.close(.{});
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try testing.expectError(error.StatementClosed, b.queryStatement(&st, .{ .values = &.{"1"} }));
    }
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        try testing.expectError(error.ProtocolViolation, rows.next());
    }
    try testing.expectError(error.ConnectionBroken, st2.close(.{}));
}

test "a NOTIFY taken while a statement's rows are open, alone or in a batch, leaves the rows to the cursor" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const notify = msg('A', "\x00\x00\x30\x39ch\x00x\x00");
    const answer = bound ++ rd_id_name ++ row_1_ann ++ notify ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ ok_ready;
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++ answer ++ answer);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare(st_sql, .{});
    defer st.deinit();
    {
        var rows = try st.query(.{ .values = &.{"1"} });
        defer rows.deinit();
        _ = (try rows.next()).?;
        var n = (try c.nextNotification()).?;
        n.deinit(testing.allocator);
        try testing.expectEqualStrings("2", (try rows.next()).?.get(0).?);
    }
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.queryStatement(&st, .{ .values = &.{"1"} });
        try b.sync();
        const r = (try b.next()).?.rows;
        _ = (try r.next()).?;
        var n = (try c.nextNotification()).?;
        n.deinit(testing.allocator);
        try testing.expectEqualStrings("2", (try r.next()).?.get(0).?);
    }
}

test "cache_statement: an eviction whose prepare fails still evicts; DISCARD ALL forgets the statements to close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const desc_none = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ ok_ready;
    const syntax = msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error\x00\x00") ++ ok_ready;
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++
            desc_none ++ bound ++ set_done ++ // A (pg_s0)
            msg('3', "") ++ syntax ++ // B fails; A closed with it
            desc_none ++ bound ++ set_done); // A again: prepared again
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 1);
        _ = try c.exec("SET a = 1", .{});
        try testing.expectError(error.ServerError, c.exec("SET b ==", .{}));
        _ = try c.exec("SET a = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        try testing.expectEqualStrings("PDSBDESCPDSPDSBDESX", p.sentTags(&tags));
    }
    {
        const plan = msg('E', "SERROR\x00VERROR\x00C0A000\x00Mcached plan must not change result type\x00\x00") ++ ok_ready;
        var p: Pipe = .init(testing.allocator, trust_ok ++
            desc_none ++ bound ++ set_done ++ // A
            bound ++ plan ++ // A: 0A000, to be closed
            parsed_bound ++ msg('n', "") ++ msg('C', "DISCARD ALL\x00") ++ ok_ready ++
            desc_none ++ bound ++ set_done); // B: nothing to close any more
        defer p.deinit();
        const c = try connectMode(io, &p, .cache_statement, 8);
        _ = try c.exec("SET a = 1", .{});
        try testing.expectError(error.ServerError, c.exec("SET a = 1", .{}));
        _ = try c.exec("DISCARD ALL", .{ .mode = .exec });
        _ = try c.exec("SET b = 1", .{});
        c.close();
        var tags: [64]u8 = undefined;
        try testing.expectEqualStrings("PDSBDESBDESPBDESPDSBDESX", p.sentTags(&tags));
    }
}

// ── COPY, libpq's calls ──────────────────────────────────────────────────────

/// A server answering each request with its part, one part per read (the
/// first is the startup): nothing arrives before it is asked for, as from a
/// real server (bytes received while idle are dropped).
fn Answers(comptime parts: []const []const u8) type {
    return struct {
        const data = blk: {
            var d: []const u8 = "";
            for (parts) |q| d = d ++ q;
            break :blk d;
        };
        const splits = blk: {
            var o: [parts.len]usize = undefined;
            var n: usize = 0;
            for (parts, 0..) |q, i| {
                n += q.len;
                o[i] = n;
            }
            break :blk o;
        };

        fn pipe() Pipe {
            var p: Pipe = .init(testing.allocator, data);
            p.read_fails = true;
            p.splits = &splits;
            return p;
        }
    };
}

const copy_in_2 = msg('G', "\x00\x00\x02\x00\x00\x00\x00");
const copy_out_2 = msg('H', "\x00\x00\x02\x00\x00\x00\x00");
const Status = @import("query.zig").Status;

test "libpq COPY IN: CopyData buffered, CopyDone at the end, the command's result after; CopyFail with a message" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        msg('C', "COPY 2\x00") ++ ok_ready,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: stop\x00\x00") ++ ok_ready,
        parsed_bound ++ copy_in_2,
        msg('C', "COPY 0\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    try testing.expectError(error.NoCopyInProgress, L.putCopyData(c, "x"));
    try testing.expectError(error.NoCopyInProgress, L.putCopyEnd(c, null));
    {
        var r = try L.exec(c, "COPY t FROM STDIN");
        defer r.deinit();
        try testing.expectEqual(Status.copy_in, r.status);
        try testing.expectEqual(@as(usize, 2), r.nfields());
    }
    try L.putCopyData(c, "1\tx\n");
    try L.putCopyData(c, "2\t\\N\n");
    try testing.expectError(error.NoCopyInProgress, L.getCopyData(c, false));
    try L.putCopyEnd(c, null);
    {
        var r = (try L.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqualStrings("COPY 2", r.command_status);
        try testing.expect((try L.getResult(c)) == null);
    }
    {
        var r = try L.exec(c, "COPY t FROM STDIN");
        r.deinit();
    }
    try L.putCopyEnd(c, "stop");
    {
        var r = (try L.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expect((try L.getResult(c)) == null);
    }
    // Through the extended protocol: a Sync follows the CopyDone.
    {
        var r = try L.execParams(c, "COPY t FROM STDIN", .{});
        r.deinit();
    }
    try L.putCopyEnd(c, null);
    {
        var r = (try L.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqualStrings("COPY 0", r.command_status);
        try testing.expect((try L.getResult(c)) == null);
    }
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("QddcQfPBDEScS", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "d\x00\x00\x00\x081\tx\n") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "f\x00\x00\x00\x09stop\x00") != null);
}

test "libpq COPY OUT: each CopyData as it comes, the end at CopyDone; a notice on the way; the next exec drops the rest; an error ends the data" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_out_2 ++ msg('d', "1\tx\n") ++ msg('N', "SNOTICE\x00VNOTICE\x00C00000\x00Mn\x00\x00") ++ msg('d', "2\t\\N\n") ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready,
        copy_out_2 ++ msg('d', "3\ty\n") ++ msg('c', "") ++ msg('C', "COPY 1\x00") ++ ok_ready,
        msg('C', "SET\x00") ++ ok_ready,
        copy_out_2 ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    {
        var r = try L.exec(c, "COPY t TO STDOUT");
        r.deinit();
    }
    try testing.expectError(error.NoCopyInProgress, L.putCopyData(c, "x"));
    inline for (.{ "1\tx\n", "2\t\\N\n" }) |want| {
        const got = try L.getCopyData(c, false);
        defer testing.allocator.free(got.data);
        try testing.expectEqualStrings(want, got.data);
    }
    try testing.expect((try L.getCopyData(c, true)) == .done);
    {
        var r = (try L.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqualStrings("COPY 2", r.command_status);
        try testing.expect((try L.getResult(c)) == null);
    }
    {
        var r = try L.exec(c, "COPY t TO STDOUT");
        r.deinit();
    }
    // Not read: the next exec drops it.
    {
        var r = try L.exec(c, "SET x = 1");
        defer r.deinit();
        try testing.expectEqualStrings("SET", r.command_status);
    }
    {
        var r = try L.exec(c, "COPY (SELECT 1/0) TO STDOUT");
        r.deinit();
    }
    // An ErrorResponse ends the data; getResult has it.
    try testing.expect((try L.getCopyData(c, false)) == .done);
    var r = (try L.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqual(Status.fatal_error, r.status);
}

test "libpq: exec during a COPY IN fails the COPY with libpq's message first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: COPY terminated by new PQexec\x00\x00") ++ ok_ready,
        msg('C', "SET\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var r = try conn.libpq.exec(c, "COPY t FROM STDIN");
        r.deinit();
    }
    var r = try conn.libpq.exec(c, "SET x = 1");
    defer r.deinit();
    try testing.expectEqualStrings("SET", r.command_status);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "COPY terminated by new PQexec\x00") != null);
}

test "libpq COPY IN refused by the server: the error's result, then ReadyForQuery taken by the next read" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C22P02\x00Minvalid input syntax\x00\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    {
        var r = try L.exec(c, "COPY t FROM STDIN");
        r.deinit();
    }
    try L.putCopyData(c, "x\ty\n");
    try L.putCopyEnd(c, null);
    var r = (try L.getResult(c)).?;
    r.deinit();
    try testing.expectEqual(@as(?conn.Notification, null), try c.nextNotification());
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
}

// ── COPY, the query API ──────────────────────────────────────────────────────

test "copyIn: the data through a Writer as CopyData, finish gives the Complete; abort fails it with a reason" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        msg('C', "COPY 2\x00") ++ ok_ready,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: no more\x00\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        try testing.expectEqual(@as(usize, 2), cp.column_formats.len);
        try cp.writer().writeAll("1\tx\n");
        try cp.writer().print("{d}\t{s}\n", .{ 2, "y" });
        try testing.expectEqualStrings("COPY 2", (try cp.finish()).tag());
    }
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        try cp.writer().writeAll("3\tz\n");
        try cp.abort("no more");
        try testing.expectEqualStrings("57014", &c.serverError().?.sqlstate.code);
    }
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("QdcQf", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "d\x00\x00\x00\x0c1\tx\n2\ty\n") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "f\x00\x00\x00\x0cno more\x00") != null);
    // What was buffered before the abort did not go.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "3\tz") == null);
}

test "copyOut: the data through a Reader, the end at CopyDone; finish drops what is not read" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_out_2 ++ msg('d', "1\tx\n") ++ msg('N', "SNOTICE\x00VNOTICE\x00C00000\x00Mn\x00\x00") ++ msg('d', "2\ty\n") ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready,
        copy_out_2 ++ msg('d', "3\tz\n") ++ msg('d', "4\tw\n") ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready,
        copy_out_2 ++ msg('d', "5\tv\n") ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        const all = try cp.reader().allocRemaining(testing.allocator, .unlimited);
        defer testing.allocator.free(all);
        try testing.expectEqualStrings("1\tx\n2\ty\n", all);
        try testing.expectEqualStrings("COPY 2", (try cp.finish()).tag());
    }
    {
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        try testing.expectEqualStrings("3\tz\n", (try cp.next()).?);
        try testing.expectEqualStrings("COPY 2", (try cp.finish()).tag());
    }
    {
        var cp = try c.copyOut("COPY (SELECT 1/0) TO STDOUT", .{});
        defer cp.deinit();
        try testing.expectEqualStrings("5\tv\n", (try cp.next()).?);
        try testing.expectEqual(@as(?[]const u8, null), try cp.next());
        try testing.expectError(error.ServerError, cp.finish());
        try testing.expectEqualStrings("22012", &c.serverError().?.sqlstate.code);
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
}

test "a statement that is not the COPY asked for runs to its end; query meets a COPY and leaves it; a new call ends an open COPY" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready,
        copy_out_2,
        msg('d', "1\tx\n") ++ msg('c', "") ++ msg('C', "COPY 1\x00") ++ ok_ready,
        parsed_bound ++ copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: COPY abandoned by the client\x00\x00") ++ ok_ready,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: COPY abandoned by the client\x00\x00") ++ ok_ready,
        parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.NotACopy, c.copyIn("SELECT id, name FROM t", .{}));
    try testing.expectError(error.NotACopy, c.copyIn("COPY t TO STDOUT", .{}));
    try testing.expectError(error.CopyNotSupported, c.query("COPY t FROM STDIN", .{}));
    var cp = try c.copyIn("COPY t FROM STDIN", .{});
    try cp.writer().writeAll("1\tx\n");
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    try testing.expectError(error.RowsClosed, cp.finish());
    cp.deinit();
    try testing.expect(!c.broken);
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("QQPBDESfSQfPBDES", p.sentTags(&tags));
}

test "copyBoth: the server's data and this side's at once; finish ends this side and reads the command's end" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const copy_both = msg('W', "\x01\x00\x00");
    const A = Answers(&.{
        trust_ok,
        copy_both ++ msg('d', "w-one") ++ msg('d', "k-two"),
        msg('d', "w-three") ++ msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqual(@import("wire.zig").Format.binary, cb.format);
        try testing.expectEqualStrings("w-one", (try cb.next()).?);
        try testing.expectEqualStrings("k-two", (try cb.next()).?);
        try cb.writer().writeAll("r-status");
        try cb.writer().flush();
        try testing.expectEqualStrings("START_REPLICATION", (try cb.finish()).tag());
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    var tags: [16]u8 = undefined;
    try testing.expectEqualStrings("Qdc", p.sentTags(&tags));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "d\x00\x00\x00\x0cr-status") != null);
}

test "libpq COPY BOTH: putCopyEnd leaves COPY OUT, the server's CopyDone ends it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        msg('W', "\x01\x00\x00") ++ msg('d', "w-one"),
        msg('d', "w-two") ++ msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    {
        var r = try L.exec(c, "START_REPLICATION 0/0");
        defer r.deinit();
        try testing.expectEqual(Status.copy_both, r.status);
    }
    {
        const d = try L.getCopyData(c, false);
        defer testing.allocator.free(d.data);
        try testing.expectEqualStrings("w-one", d.data);
    }
    try L.putCopyData(c, "r-status");
    try L.putCopyEnd(c, null);
    try testing.expectError(error.NoCopyInProgress, L.putCopyData(c, "x"));
    {
        const d = try L.getCopyData(c, false);
        defer testing.allocator.free(d.data);
        try testing.expectEqualStrings("w-two", d.data);
    }
    try testing.expect((try L.getCopyData(c, false)) == .done);
    var r = (try L.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqualStrings("START_REPLICATION", r.command_status);
}

test "a result set where a COPY's end belongs breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ rd_id_name ++ row_1_ann ++ msg('C', "COPY 1\x00"), rd_id_name ++ msg('C', "COPY 1\x00") }) |tail| {
        const A = Answers(&.{ trust_ok, copy_out_2 ++ msg('c', "") ++ tail ++ ok_ready });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        try testing.expectError(error.ProtocolViolation, cp.finish());
        try testing.expect(c.broken);
    }
}

// ── P2.2 mutation wave ───────────────────────────────────────────────────────

/// Every CopyData payload the client sent, joined; and how many were empty.
fn sentCopyData(p: *const Pipe, gpa: std.mem.Allocator) !struct { []u8, usize } {
    const w = p.written.items;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var empty: usize = 0;
    var i: usize = std.mem.readInt(u32, w[0..4], .big);
    while (i + 5 <= w.len) {
        const len = std.mem.readInt(u32, w[i + 1 ..][0..4], .big);
        if (w[i] == 'd') {
            if (len == 4) empty += 1;
            try out.appendSlice(gpa, w[i + 5 .. i + 1 + len]);
        }
        i += 1 + len;
    }
    return .{ try out.toOwnedSlice(gpa), empty };
}

test "copyIn's writer: large and repeated writes arrive whole, in order, without empty messages; a failed write breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{ trust_ok, copy_in_2, msg('C', "COPY 9\x00") ++ ok_ready, copy_in_2 });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const big = try testing.allocator.alloc(u8, 150_000);
    defer testing.allocator.free(big);
    for (big, 0..) |*b, i| b.* = @intCast(i % 251);
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        const w = cp.writer();
        try w.writeAll("head");
        try w.writeAll(big);
        try w.splatByteAll('z', 70_000);
        var parts = [_][]const u8{ "a", "", "bc" };
        try w.writeVecAll(&parts);
        try w.writeAll("tail");
        _ = try cp.finish();
    }
    const got, const empty = try sentCopyData(&p, testing.allocator);
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 0), empty);
    try testing.expectEqual(@as(usize, 4 + big.len + 70_000 + 3 + 4), got.len);
    try testing.expectEqualStrings("head", got[0..4]);
    try testing.expectEqualSlices(u8, big, got[4..][0..big.len]);
    try testing.expectEqual(@as(usize, 70_000), std.mem.count(u8, got[4 + big.len ..][0..70_000], "z"));
    try testing.expectEqualStrings("abctail", got[got.len - 7 ..]);
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        p.fail_writes = true;
        try testing.expectError(error.WriteFailed, cp.writer().writeAll(big));
        try testing.expect(c.broken);
    }
}

test "a drained or broken COPY refuses writes and reads; abort refuses a NUL; deinit fails an open COPY IN" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const failed = msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed: COPY abandoned by the client\x00\x00") ++ ok_ready;
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        failed ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready,
        copy_out_2 ++ msg('d', "1\tx\n"),
        msg('d', "2\ty\n") ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready ++ parsed_bound ++ rows_reply,
        copy_in_2,
        failed,
        copy_in_2,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        try testing.expectError(error.EmbeddedNul, cp.abort("a\x00b"));
        _ = try c.exec("SET x = 1", .{});
        try cp.writer().writeAll("late\n");
        try testing.expectError(error.WriteFailed, cp.writer().flush());
        try testing.expectError(error.RowsClosed, cp.finish());
    }
    {
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        var rows = try c.query("SELECT id, name FROM t", .{});
        try testing.expectError(error.RowsClosed, cp.next());
        try testing.expectError(error.ReadFailed, cp.reader().takeByte());
        try testing.expectEqual(@as(?conn.ReplyError, error.ProtocolViolation), cp.failure());
        try testing.expectError(error.RowsClosed, cp.finish());
        cp.deinit(); // leaves the newer rows alone
        try testing.expectEqualStrings("ann", (try rows.next()).?.get(1).?);
        rows.deinit();
    }
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        try cp.writer().writeAll("1\tx\n");
        cp.deinit(); // fails it
    }
    try testing.expect(std.mem.indexOf(u8, p.written.items, "COPY abandoned by the client\x00") != null);
    // A broken connection: the writer refuses.
    var cp = try c.copyIn("COPY t FROM STDIN", .{});
    defer cp.deinit();
    c.broken = true;
    try cp.writer().writeAll("x");
    try testing.expectError(error.WriteFailed, cp.writer().flush());
}

test "copyOut: a message read in part, then whole by next(); notices go to the handler; a CopyData larger than the read buffer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const big_d = "d" ++ comptime be32(4 + n_big) ++ big_bytes;
    const A = Answers(&.{
        trust_ok,
        copy_out_2 ++ msg('d', "abcdef") ++ msg('N', "SNOTICE\x00VNOTICE\x00C00000\x00Mmid-copy\x00\x00") ++ msg('d', "ghij") ++ msg('d', "klm"),
        big_d ++ msg('c', "") ++ msg('C', "COPY 4\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    var h: Hooks = .{};
    const c = try connectHooked(io, &p, "host=127.0.0.1 user=u sslmode=disable", &h, .handlers);
    defer c.close();
    var cp = try c.copyOut("COPY t TO STDOUT", .{});
    defer cp.deinit();
    var buf: [2]u8 = undefined;
    var fw: Writer = .fixed(&buf);
    try cp.reader().streamExact(&fw, 2);
    try testing.expectEqualStrings("ab", &buf);
    try testing.expectEqualStrings("cdef", (try cp.next()).?);
    try testing.expectEqualStrings("ghij", (try cp.next()).?);
    try testing.expectEqual(@as(usize, 1), h.notices);
    try testing.expectEqualStrings("klm", (try cp.next()).?);
    try testing.expectEqual(@as(usize, n_big), (try cp.next()).?.len);
    try testing.expectEqual(@as(?[]const u8, null), try cp.next());
    try testing.expectEqual(@as(?[]const u8, null), try cp.next());
    try testing.expectEqualStrings("COPY 4", (try cp.finish()).tag());
}

test "copyBoth: its writer sends at each flush, finish sends what is buffered first and ends this side once; an error ends both; deinit finishes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const both_1 = msg('W', "\x01\x00\x01\x00\x01");
    const A = Answers(&.{
        trust_ok,
        both_1 ++ msg('d', "w1"),
        msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready,
        both_1,
        msg('E', "SERROR\x00VERROR\x00C58P02\x00Mrequested WAL segment has already been removed\x00\x00") ++ ok_ready,
        both_1,
        msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqual(@as(usize, 1), cb.column_formats.len);
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        try cb.writer().writeAll("status-1");
        try cb.writer().flush();
        // Sent at the flush, before anything else is read.
        try testing.expect(std.mem.indexOf(u8, p.written.items, "status-1") != null);
        try cb.writer().writeAll("status-2"); // finish sends it before CopyDone
        try testing.expectEqualStrings("START_REPLICATION", (try cb.finish()).tag());
        // Over: it says so.
        try testing.expectError(error.RowsClosed, cb.next());
        try testing.expectError(error.RowsClosed, cb.finish());
    }
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqual(@as(?[]const u8, null), try cb.next());
        try testing.expectError(error.ServerError, cb.finish());
        try testing.expectEqualStrings("58P02", &c.serverError().?.sqlstate.code);
    }
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        cb.deinit(); // ends this side, reads the end
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    var tags: [32]u8 = undefined;
    try testing.expectEqualStrings("QddcQQc", p.sentTags(&tags));
}

test "a new call ends an open COPY BOTH: CopyDone sent, the server's data dropped" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        msg('W', "\x01\x00\x00") ++ msg('d', "w1"),
        msg('d', "w2") ++ msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
    defer cb.deinit();
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    try testing.expectError(error.RowsClosed, cb.next());
    var tags: [16]u8 = undefined;
    try testing.expectEqualStrings("QcPBDES", p.sentTags(&tags));
}

test "a COPY's end that is empty or bare breaks the connection; a statement that fails is the server's error, not NotACopy" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ msg('I', ""), "" }) |instead| {
        const A = Answers(&.{ trust_ok, copy_out_2 ++ msg('c', "") ++ instead ++ ok_ready });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        try testing.expectError(error.ProtocolViolation, cp.finish());
        try testing.expect(c.broken);
    }
    const A = Answers(&.{ trust_ok, msg('E', "SERROR\x00VERROR\x00C42P01\x00Mrelation does not exist\x00\x00") ++ ok_ready });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.ServerError, c.copyIn("COPY nowhere FROM STDIN", .{}));
    try testing.expect(!c.broken);
}

test "COPY calls drain open rows first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ rows_reply,
        copy_in_2,
        msg('C', "COPY 0\x00") ++ ok_ready,
        parsed_bound ++ rows_reply,
        copy_out_2 ++ msg('c', "") ++ msg('C', "COPY 0\x00") ++ ok_ready,
        parsed_bound ++ rows_reply,
        msg('W', "\x01\x00\x00"),
        msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    inline for (.{ "in", "out", "both" }) |kind| {
        var rows = try c.query("SELECT id, name FROM t", .{});
        if (comptime std.mem.eql(u8, kind, "in")) {
            var cp = try c.copyIn("COPY t FROM STDIN", .{});
            defer cp.deinit();
            _ = try cp.finish();
        } else if (comptime std.mem.eql(u8, kind, "out")) {
            var cp = try c.copyOut("COPY t TO STDOUT", .{});
            defer cp.deinit();
            _ = try cp.finish();
        } else {
            var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
            defer cb.deinit();
            _ = try cb.finish();
        }
        try testing.expectError(error.RowsClosed, rows.next());
        rows.deinit();
    }
}

test "libpq COPY: refused on a broken connection and during COPY BOTH; async without data is none; a lost connection; a large CopyData" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const L = conn.libpq;
    {
        const big_d = "d" ++ comptime be32(4 + n_big) ++ big_bytes;
        const A = Answers(&.{
            trust_ok,
            copy_out_2,
            msg('N', "SNOTICE\x00VNOTICE\x00C00000\x00Mmid-copy\x00\x00") ++ big_d ++ msg('c', "") ++ msg('C', "COPY 1\x00") ++ ok_ready,
            msg('W', "\x01\x00\x00"),
            msg('d', "w"),
        });
        var p = A.pipe();
        defer p.deinit();
        var h: Hooks = .{};
        const c = try connectHooked(io, &p, "host=127.0.0.1 user=u sslmode=disable", &h, .handlers);
        defer c.close();
        {
            var r = try L.exec(c, "COPY t TO STDOUT");
            r.deinit();
        }
        try testing.expect((try L.getCopyData(c, true)) == .none);
        const d = try L.getCopyData(c, false);
        defer testing.allocator.free(d.data);
        try testing.expectEqual(@as(usize, n_big), d.data.len);
        try testing.expectEqual(@as(usize, 1), h.notices);
        try testing.expect((try L.getCopyData(c, false)) == .done);
        {
            var r = (try L.getResult(c)).?;
            r.deinit();
            try testing.expect((try L.getResult(c)) == null);
        }
        {
            var r = try L.exec(c, "START_REPLICATION 0/0");
            r.deinit();
        }
        try testing.expectError(error.CopyInProgress, L.exec(c, "SELECT 1"));
        const w = try L.getCopyData(c, false);
        testing.allocator.free(w.data);
        // The stream ends here: lost.
        try testing.expectError(error.ConnectionLost, L.getCopyData(c, false));
        try testing.expectError(error.ConnectionBroken, L.putCopyData(c, "x"));
        try testing.expectError(error.ConnectionBroken, L.putCopyEnd(c, null));
    }
}

test "COPY writers: vectored writes with large parts and empty ones; failures at the buffered and the middle parts; a stale writer while a newer COPY runs" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const big = try testing.allocator.alloc(u8, 100_000);
    defer testing.allocator.free(big);
    @memset(big, 'b');
    const both = msg('W', "\x01\x00\x00");
    const end_both = msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready;
    inline for (.{ "in", "both" }) |kind| {
        const is_in = comptime std.mem.eql(u8, kind, "in");
        const start = if (is_in) copy_in_2 else both;
        const end = if (is_in) msg('C', "COPY 1\x00") ++ ok_ready else end_both;
        const A = Answers(&.{ trust_ok, start, end, start, start ++ start });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        {
            var cp = if (is_in) try c.copyIn("COPY t FROM STDIN", .{}) else try c.copyBoth("START_REPLICATION 0/0", .{});
            defer cp.deinit();
            var parts = [_][]const u8{ big, "", big, "x" };
            try cp.writer().writeVecAll(&parts);
            _ = try cp.finish();
        }
        const got, const empty = try sentCopyData(&p, testing.allocator);
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, 0), empty);
        try testing.expectEqual(@as(usize, 2 * big.len + 1), got.len);
        try testing.expectEqual(@as(u8, 'x'), got[got.len - 1]);
        {
            // A failure while the buffer is sent.
            var cp = if (is_in) try c.copyIn("COPY t FROM STDIN", .{}) else try c.copyBoth("START_REPLICATION 0/0", .{});
            p.fail_writes = true;
            var failed = false;
            for (0..200) |_| cp.writer().writeAll(big[0..1000]) catch {
                failed = true;
                break;
            };
            try testing.expect(failed);
            try testing.expect(c.broken);
            cp.deinit();
        }
    }
    {
        // A middle part fails.
        const A = Answers(&.{ trust_ok, copy_in_2 });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        p.fail_writes = true;
        var parts = [_][]const u8{ big, big, "x" };
        try testing.expectError(error.WriteFailed, cp.writer().writeVecAll(&parts));
        try testing.expect(c.broken);
    }
    {
        // The first COPY IN was ended by the next call; its writer refuses
        // while the newer one runs.
        const failed_in = msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed\x00\x00") ++ ok_ready;
        const A = Answers(&.{ trust_ok, copy_in_2, failed_in ++ copy_in_2, msg('C', "COPY 0\x00") ++ ok_ready });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var old = try c.copyIn("COPY t FROM STDIN", .{});
        defer old.deinit();
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        defer cp.deinit();
        try old.writer().writeAll("stale\n");
        try testing.expectError(error.WriteFailed, old.writer().flush());
        _ = try cp.finish();
        try testing.expect(std.mem.indexOf(u8, p.written.items, "stale") == null);
    }
}

test "deinit of an open COPY ends it at once; NotACopy reads to the end at once; a bare ReadyForQuery is NotACopy" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        copy_in_2,
        msg('E', "SERROR\x00VERROR\x00C57014\x00MCOPY from stdin failed\x00\x00") ++ ok_ready,
        copy_out_2 ++ msg('d', "1\n"),
        msg('d', "2\n") ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready,
        rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ ok_ready,
        ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{});
        cp.deinit();
        try testing.expect(std.mem.indexOf(u8, p.written.items, "f\x00\x00\x00\x21COPY abandoned by the client\x00") != null);
        try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    }
    {
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        cp.deinit();
        try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    }
    try testing.expectError(error.NotACopy, c.copyOut("SELECT id, name FROM t", .{}));
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    try testing.expectError(error.NotACopy, c.copyOut("", .{}));
}

test "copyOut: two CopyData messages larger than the read buffer in a row; a large notice on the way" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const big_d = "d" ++ comptime be32(4 + n_big) ++ big_bytes;
    const big_n = "N" ++ comptime be32(4 + 9 + n_big + 2) ++ "SNOTICE\x00M" ++ big_bytes ++ "\x00\x00";
    const A = Answers(&.{
        trust_ok,
        copy_out_2,
        big_d ++ big_n ++ big_d ++ msg('c', "") ++ msg('C', "COPY 2\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var cp = try c.copyOut("COPY t TO STDOUT", .{});
    defer cp.deinit();
    try testing.expectEqual(@as(usize, n_big), (try cp.next()).?.len);
    try testing.expectEqual(@as(usize, n_big), (try cp.next()).?.len);
    try testing.expectEqual(@as(?[]const u8, null), try cp.next());
    try testing.expectEqualStrings("COPY 2", (try cp.finish()).tag());
}

test "libpq COPY BOTH: the server ends its side first; this side still sends, then ends" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        msg('W', "\x01\x00\x00") ++ msg('c', ""),
        msg('C', "START_REPLICATION\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    {
        var r = try L.exec(c, "START_REPLICATION 0/0");
        r.deinit();
    }
    try testing.expect((try L.getCopyData(c, false)) == .done);
    try L.putCopyData(c, "last status");
    try L.putCopyEnd(c, null);
    var r = (try L.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqualStrings("START_REPLICATION", r.command_status);
}

test "copyBoth's writer: splatted and vectored writes; failures in each part; a stale writer while a newer COPY BOTH runs" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const both = msg('W', "\x01\x00\x00");
    const end_both = msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ ok_ready;
    const big = try testing.allocator.alloc(u8, 100_000);
    defer testing.allocator.free(big);
    @memset(big, 'b');
    {
        const A = Answers(&.{ trust_ok, both, end_both });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try cb.writer().splatByteAll('s', 150_000);
        _ = try cb.finish();
        const got, _ = try sentCopyData(&p, testing.allocator);
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, 150_000), got.len);
    }
    inline for (.{ "middle", "splat", "flush" }) |where| {
        const A = Answers(&.{ trust_ok, both });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        p.fail_writes = true;
        const w = cb.writer();
        if (comptime std.mem.eql(u8, where, "middle")) {
            var parts = [_][]const u8{ big, big, "x" };
            try testing.expectError(error.WriteFailed, w.writeVecAll(&parts));
        } else if (comptime std.mem.eql(u8, where, "splat")) {
            try testing.expectError(error.WriteFailed, w.splatByteAll('s', 150_000));
        } else {
            try w.writeAll("small");
            try testing.expectError(error.WriteFailed, w.flush());
        }
        try testing.expect(c.broken);
    }
    {
        const A = Answers(&.{ trust_ok, both, end_both ++ both, end_both });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var old = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer old.deinit();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try old.writer().writeAll("stale");
        try testing.expectError(error.WriteFailed, old.writer().flush());
        _ = try cb.finish();
        try testing.expect(std.mem.indexOf(u8, p.written.items, "stale") == null);
    }
}

test "copyOut: a large ErrorResponse ends the data; a COPY response inside a batch's rows breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        const big_e = "E" ++ comptime be32(4 + 15 + n_big + 2) ++ "SERROR\x00C22012\x00M" ++ big_bytes ++ "\x00\x00";
        const A = Answers(&.{ trust_ok, copy_out_2, msg('d', "1\n") ++ big_e ++ ok_ready });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        try testing.expectEqualStrings("1\n", (try cp.next()).?);
        try testing.expectEqual(@as(?[]const u8, null), try cp.next());
        try testing.expectError(error.ServerError, cp.finish());
        try testing.expectEqual(@as(usize, n_big), c.serverError().?.messageText().len);
    }
    {
        const A = Answers(&.{ trust_ok, parsed_bound ++ rd_id_name ++ row_1_ann ++ copy_out_2 });
        var p = A.pipe();
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("SELECT id, name FROM t", .{});
        try b.sync();
        const r = (try b.next()).?.rows;
        _ = (try r.next()).?;
        try testing.expectError(error.CopyNotSupported, r.next());
        try testing.expect(c.broken);
        try testing.expectEqual(@as(?conn.Row, null), try r.next());
    }
}

test "escaping follows the client encoding the server reports; libpq's shape stops at a NUL and keeps the reason" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        // PQsetClientEncoding('GBK'): the server reports it with the answer.
        msg('S', "client_encoding\x00GBK\x00") ++ msg('C', "SET\x00") ++ msg('Z', "I"),
        // An encoding name this module does not know.
        msg('S', "client_encoding\x00KLINGON\x00") ++ msg('C', "SET\x00") ++ msg('Z', "I"),
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();

    // UTF8 from the startup: a cut-off character is refused before any output.
    try testing.expectEqual(@as(?@import("encoding.zig").Encoding, .utf8), c.clientEncoding());
    try c.escapeLiteral(&aw.writer, "Zürich's \\");
    try testing.expectEqualStrings(" E'Zürich''s \\\\'", aw.written());
    aw.clearRetainingCapacity();
    try testing.expectError(error.IncompleteMultibyteCharacter, c.escapeIdentifier(&aw.writer, "ab\xc3"));
    try testing.expectEqual(@as(usize, 0), aw.written().len);
    try testing.expectError(error.ContainsNul, c.escapeLiteral(&aw.writer, "a\x00b"));
    // libpq's shape: up to the NUL; a failure is null with the reason kept.
    const cut = (try L.escapeLiteral(c, testing.allocator, "a'\x00b")).?;
    defer testing.allocator.free(cut);
    try testing.expectEqualStrings("'a'''", cut);
    try testing.expectEqual(@as(?[]u8, null), try L.escapeLiteral(c, testing.allocator, "\xff"));
    try testing.expectEqualStrings("invalid multibyte character\n", L.errorMessage(c));
    var buf: [16]u8 = undefined;
    var failed = false;
    try testing.expectEqual(@as(usize, 4), try L.escapeStringConn(c, &buf, "\xe2'", &failed));
    try testing.expect(failed);
    try testing.expectEqualSlices(u8, "\xc0 ''\x00", buf[0..5]);
    try testing.expectEqualStrings("incomplete multibyte character\n", L.errorMessage(c));
    try testing.expectError(error.NoSpaceLeft, L.escapeStringConn(c, buf[0..4], "abc", null));
    const hex = try L.escapeByteaConn(c, testing.allocator, "\x01\xab");
    defer testing.allocator.free(hex);
    // No standard_conforming_strings report yet: off, as libpq assumes.
    try testing.expect(!c.standardConformingStrings());
    try testing.expectEqualStrings("\\\\x01ab", hex);

    // GBK: a trail byte 0x5c is part of its character, not a backslash.
    try testing.expectEqual(@as(i32, 0), try L.setClientEncoding(c, "GBK"));
    try testing.expectEqual(@as(i32, 37), L.clientEncoding(c));
    aw.clearRetainingCapacity();
    try c.escapeLiteral(&aw.writer, "\x81\\'");
    try testing.expectEqualStrings("'\x81\\'''", aw.written());
    // An encoding this module does not know: the query API refuses, libpq's
    // shape escapes as SQL_ASCII, as libpq does.
    try testing.expectEqual(@as(i32, 0), try L.setClientEncoding(c, "KLINGON"));
    try testing.expectEqual(@as(?@import("encoding.zig").Encoding, null), c.clientEncoding());
    try testing.expectError(error.UnknownClientEncoding, c.escapeLiteral(&aw.writer, "x"));
    try testing.expectEqual(@as(i32, 0), L.clientEncoding(c));
    const ascii = (try L.escapeIdentifier(c, testing.allocator, "\xff\"")).?;
    defer testing.allocator.free(ascii);
    try testing.expectEqualStrings("\"\xff\"\"\"", ascii);
    // The names went to the server as escaped literals.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "set client_encoding to 'GBK'\x00") != null);
}

test "encoding names and numbers as libpq's functions report them" {
    const L = conn.libpq;
    try testing.expectEqual(@as(i32, 6), L.charToEncoding("unicode"));
    try testing.expectEqual(@as(i32, -1), L.charToEncoding("utf-9"));
    try testing.expectEqual(@as(i32, 6), L.charToEncoding("UTF8\x00junk"));
    try testing.expectEqualStrings("EUC_TW", L.encodingToChar(4));
    try testing.expectEqualStrings("", L.encodingToChar(7));
    try testing.expectEqual(@as(i32, -1), L.validServerEncoding("SJIS"));
    try testing.expectEqual(@as(i32, 8), L.validServerEncoding("latin1"));
    try testing.expectEqual(@as(i32, 0), L.validServerEncodingId(41));
    try testing.expectEqual(@as(i32, 1), L.validServerEncodingId(0));
    try testing.expectEqual(@as(i32, 4), L.mblen("\x84\x31", 39));
    try testing.expectEqual(@as(i32, 1), L.mblen("\xc3", 99));
    try testing.expectEqual(@as(i32, 1), L.mblenBounded("\xe2\x00", 6));
    var vars = std.StringHashMap([]const u8).init(testing.allocator);
    defer vars.deinit();
    const Env = struct {
        fn get(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
            const m: *std.StringHashMap([]const u8) = @ptrCast(@alignCast(ctx.?));
            return m.get(name);
        }
    };
    var env = config.Environment.none;
    env.ctx = &vars;
    env.getenvFn = Env.get;
    try testing.expectEqual(@as(i32, 0), L.env2encoding(&env));
    try vars.put("PGCLIENTENCODING", "win1251");
    try testing.expectEqual(@as(i32, 23), L.env2encoding(&env));
    try vars.put("PGCLIENTENCODING", "nonsense");
    try testing.expectEqual(@as(i32, 0), L.env2encoding(&env));
}

test "large objects: a descriptor needs a transaction; a read answered with more than asked is a protocol violation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const lo = @import("largeobject.zig");
    const col_int4 = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x01";
    const col_bytea = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x11" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x01";
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ msg('n', "") ++ msg('C', "BEGIN\x00") ++ msg('Z', "T"),
        // lo_open: descriptor 0.
        parsed_bound ++ msg('T', "\x00\x01lo_open\x00" ++ col_int4) ++ msg('D', "\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T"),
        // loread asked for 3 bytes, given 5.
        parsed_bound ++ msg('T', "\x00\x01loread\x00" ++ col_bytea) ++ msg('D', "\x00\x01\x00\x00\x00\x05hello") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T"),
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.NotInTransaction, lo.open(c, 42, .{}));
    var none: [4]u8 = undefined;
    var w: Writer = .fixed(&none);
    try testing.expectError(error.NotInTransaction, lo.exportTo(c, 42, &w));
    _ = try c.exec("BEGIN", .{});
    const obj = try lo.open(c, 42, .{ .write = true });
    try testing.expectEqual(@as(i32, 0), obj.fd);
    var buf: [3]u8 = undefined;
    try testing.expectError(error.ProtocolViolation, obj.read(&buf));
    // The arguments went as binary int4/oid: lo_open(42, INV_READ|INV_WRITE).
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x02\x00\x00\x00\x04\x00\x00\x00\x2a\x00\x00\x00\x04\x00\x06\x00\x00") != null);
}

/// The answer to one large-object function call: one column of `typ`
/// (binary), one row with `value` (null: no row), in a transaction.
fn loReply(comptime typ: []const u8, comptime size: []const u8, comptime value: ?[]const u8) []const u8 {
    comptime {
        const col = "\x00\x00\x00\x00\x00\x00" ++ typ ++ size ++ "\xff\xff\xff\xff" ++ "\x00\x01";
        var len: [4]u8 = undefined;
        const row = if (value) |v| blk: {
            std.mem.writeInt(u32, &len, v.len, .big);
            break :blk msg('D', "\x00\x01" ++ len ++ v);
        } else "";
        return parsed_bound ++ msg('T', "\x00\x01f\x00" ++ col) ++ row ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T");
    }
}
const lo_int4 = "\x00\x00\x00\x17";
const lo_int8 = "\x00\x00\x00\x14";
const lo_oid = "\x00\x00\x00\x1a";
const lo_bytea = "\x00\x00\x00\x11";
fn loI4(comptime v: []const u8) []const u8 {
    return loReply(lo_int4, "\x00\x04", v);
}
fn loI8(comptime v: []const u8) []const u8 {
    return loReply(lo_int8, "\x00\x08", v);
}
fn loBytes(comptime v: []const u8) []const u8 {
    return loReply(lo_bytea, "\xff\xff", v);
}
const lo_err = msg('E', "SERROR\x00VERROR\x00C42704\x00Mlarge object 9 does not exist\x00\x00") ++ msg('Z', "E");

test "libpq's lo_* calls: values, the server's error as -1 with its text, client-side refusals, import and export" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{
        trust_ok,
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2a"), // lo_create(42)
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x4d"), // lo_creat → 77
        loI4("\x00\x00\x00\x00"), // lo_open → 0
        loI4("\x00\x00\x00\x03"), // lowrite → 3
        loI4("\x00\x00\x00\x01"), // lo_lseek → 1
        loI8("\x00\x00\x00\x00\x00\x00\x00\x01"), // lo_lseek64 → 1
        loI4("\x00\x00\x00\x01"), // lo_tell
        loI8("\x00\x00\x00\x00\x00\x00\x00\x02"), // lo_tell64
        loBytes("bc"), // loread
        loI4("\x00\x00\x00\x00"), // lo_truncate
        loI4("\x00\x00\x00\x00"), // lo_truncate64
        loI4("\x00\x00\x00\x00"), // lo_close
        loI4("\x00\x00\x00\x01"), // lo_unlink
        lo_err, // lo_open of a missing object
        loBytes("hello"), // loread of 2 answered with 5
        loI4("\x00\x01"), // lo_tell answered with two bytes
        loReply(lo_int4, "\x00\x04", null), // lo_close answered with no row
        // lo_import: creat, open, write, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x58"),
        loI4("\x00\x00\x00\x00"),
        loI4("\x00\x00\x00\x03"),
        loI4("\x00\x00\x00\x00"),
        // lo_import_with_oid: create, open, a failed write (no close after).
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x59"),
        loI4("\x00\x00\x00\x01"),
        lo_err,
        // lo_export: open, read, read (end), close.
        loI4("\x00\x00\x00\x00"),
        loBytes("xyz"),
        loBytes(""),
        loI4("\x00\x00\x00\x00"),
        // lo_export of a missing object.
        lo_err,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    try testing.expectEqual(@as(u32, 42), try L.loCreate(c, 42));
    try testing.expectEqual(@as(u32, 77), try L.loCreat(c, 0x60000));
    try testing.expectEqual(@as(i32, 0), try L.loOpen(c, 42, 0x60000));
    try testing.expectEqual(@as(i32, 3), try L.loWrite(c, 0, "abc"));
    try testing.expectEqual(@as(i32, 1), try L.loLseek(c, 0, 1, 0));
    try testing.expectEqual(@as(i64, 1), try L.loLseek64(c, 0, 1, 0));
    try testing.expectEqual(@as(i32, 1), try L.loTell(c, 0));
    try testing.expectEqual(@as(i64, 2), try L.loTell64(c, 0));
    var buf: [5]u8 = undefined;
    try testing.expectEqual(@as(i32, 2), try L.loRead(c, 0, &buf));
    try testing.expectEqualStrings("bc", buf[0..2]);
    try testing.expectEqual(@as(i32, 0), try L.loTruncate(c, 0, 1));
    try testing.expectEqual(@as(i32, 0), try L.loTruncate64(c, 0, 1));
    try testing.expectEqual(@as(i32, 0), try L.loClose(c, 0));
    try testing.expectEqual(@as(i32, 1), try L.loUnlink(c, 42));
    try testing.expectEqualStrings("", L.errorMessage(c));
    try testing.expectEqual(@as(i32, -1), try L.loOpen(c, 9, 0x40000));
    try testing.expectEqualStrings("ERROR:  large object 9 does not exist\n", L.errorMessage(c));
    try testing.expectEqual(@as(i32, -1), try L.loRead(c, 0, buf[0..2]));
    try testing.expectEqualStrings("server returned more data than requested\n", L.errorMessage(c));
    try testing.expectEqual(@as(i32, -1), try L.loTell(c, 0));
    try testing.expectEqual(@as(i32, -1), try L.loClose(c, 0));
    // Refused before anything is sent.
    try testing.expectEqual(@as(i32, -1), try L.loTruncate(c, 0, @as(usize, std.math.maxInt(i32)) + 1));
    try testing.expectEqualStrings("argument of lo_truncate exceeds integer range\n", L.errorMessage(c));
    var r: std.Io.Reader = .fixed("abc");
    try testing.expectEqual(@as(u32, 88), try L.loImport(c, &r, 0));
    var r2: std.Io.Reader = .fixed("q");
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &r2, 89));
    try testing.expectEqualStrings("ERROR:  large object 9 does not exist\n", L.errorMessage(c));
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectEqual(@as(i32, 1), try L.loExport(c, 88, &out.writer));
    try testing.expectEqualStrings("xyz", out.written());
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &out.writer));
    // lo_import_with_oid sent 89 as an OID; lo_open INV_WRITE.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x00\x00\x04\x00\x00\x00\x59") != null);
}

test "large objects through the query API: create, open, writer, seek, reader, truncate, close, import, export, unlink" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const lo = @import("largeobject.zig");
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ msg('n', "") ++ msg('C', "BEGIN\x00") ++ msg('Z', "T"),
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2a"), // create(0) → 42
        loI4("\x00\x00\x00\x00"), // open → 0
        loI4("\x00\x00\x00\x05"), // the writer's flush: lowrite 5
        loI8("\x00\x00\x00\x00\x00\x00\x00\x05"), // tell
        loI8("\x00\x00\x00\x00\x00\x00\x00\x01"), // seek(1, start)
        loBytes("ello"), loBytes(""), // the reader: two loread calls
        loI4("\x00\x00\x00\x00"), // truncate
        loI4("\x00\x00\x00\x04"), // lowrite answered short
        loI4("\x00\x00\x00\x00"), // close
        // import: create, open, write, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2b"),
        loI4("\x00\x00\x00\x01"),
        loI4("\x00\x00\x00\x02"),
        loI4("\x00\x00\x00\x00"),
        // exportTo: open, read, read, close.
        loI4("\x00\x00\x00\x01"),
        loBytes("hi"),
        loBytes(""),
        loI4("\x00\x00\x00\x00"),
        loI4("\x00\x00\x00\x01"), // unlink
        lo_err, // open of a missing object
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    _ = try c.exec("BEGIN", .{});
    const oid = try lo.create(c, 0);
    try testing.expectEqual(@as(u32, 42), oid);
    const obj = try lo.open(c, oid, .{ .write = true });
    var wbuf: [64]u8 = undefined;
    var wr = obj.writer(&wbuf);
    try wr.interface.writeAll("hello");
    try wr.interface.flush();
    try testing.expectEqual(@as(i64, 5), try obj.tell());
    try testing.expectEqual(@as(i64, 1), try obj.seek(1, .start));
    var rbuf: [64]u8 = undefined;
    var rd = obj.reader(&rbuf);
    const all = try rd.interface.allocRemaining(testing.allocator, .unlimited);
    defer testing.allocator.free(all);
    try testing.expectEqualStrings("ello", all);
    try obj.truncate(3);
    try testing.expectError(error.ProtocolViolation, obj.write("hello"));
    try obj.close();
    var r: std.Io.Reader = .fixed("hi");
    try testing.expectEqual(@as(u32, 43), try lo.import(c, &r, 0));
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try lo.exportTo(c, 43, &out.writer);
    try testing.expectEqualStrings("hi", out.written());
    try lo.unlink(c, 43);
    try testing.expectError(error.ServerError, lo.open(c, 9, .{}));
    try testing.expectEqualStrings("42704", c.serverError().?.field('C').?);
    // seek(1, .start): fd 0, offset 1 as int8, whence 0; open with INV_WRITE|INV_READ.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x00\x00\x04\x00\x06\x00\x00") != null);
}

/// What the client sent, one line per Parse (`P <sql>`) and Bind
/// (`B <formats> <values hex> <result formats>`), after the startup packet.
fn sentCalls(p: *const Pipe, gpa: std.mem.Allocator) ![]u8 {
    var out: Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = p.written.items;
    var i: usize = std.mem.readInt(u32, w[0..4], .big);
    while (i + 5 <= w.len) {
        const tag = w[i];
        const len = std.mem.readInt(u32, w[i + 1 ..][0..4], .big);
        const body = w[i + 5 .. i + 1 + len];
        i += 1 + len;
        switch (tag) {
            'P' => {
                const name_end = std.mem.indexOfScalar(u8, body, 0).?;
                const sql = std.mem.sliceTo(body[name_end + 1 ..], 0);
                try out.writer.print("P {s}\n", .{sql});
            },
            'B' => {
                var r: std.Io.Reader = .fixed(body);
                _ = try r.takeDelimiterInclusive(0);
                _ = try r.takeDelimiterInclusive(0);
                try out.writer.writeAll("B");
                for (0..try r.takeInt(u16, .big)) |_| try out.writer.print(" f{d}", .{try r.takeInt(u16, .big)});
                for (0..try r.takeInt(u16, .big)) |_| {
                    const n = try r.takeInt(i32, .big);
                    if (n < 0) try out.writer.writeAll(" ~") else try out.writer.print(" {x}", .{try r.take(@intCast(n))});
                }
                for (0..try r.takeInt(u16, .big)) |_| try out.writer.print(" r{d}", .{try r.takeInt(u16, .big)});
                try out.writer.writeByte('\n');
            },
            'Q' => try out.writer.print("Q {s}\n", .{std.mem.sliceTo(body, 0)}),
            else => {},
        }
    }
    return out.toOwnedSlice();
}

test "large objects: the calls as sent — functions, binary formats, modes, whence, offsets, chunk sizes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const lo = @import("largeobject.zig");
    const big = try testing.allocator.alloc(u8, lo.max_chunk + 1);
    defer testing.allocator.free(big);
    @memset(big, 'z');
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ msg('n', "") ++ msg('C', "BEGIN\x00") ++ msg('Z', "T"),
        loI4("\x00\x00\x00\x07"), // open(42, read only) → 7
        loI8("\x00\x00\x00\x00\x00\x00\x00\x09"), // seek(-3, end)
        loI8("\x00\x00\x00\x00\x00\x00\x00\x02"), // seek(2, current)
        loBytes("ab"), // read with a 2-byte buffer
        loI4("\x00\x10\x00\x00"), loI4("\x00\x00\x00\x01"), // a write of max_chunk + 1: two lowrite
        loI4("\x00\x00\x00\x01"), // a one-byte write
        // The writer without a buffer: a vectored write and a splat.
        loI4("\x00\x00\x00\x02"),
        loI4("\x00\x00\x00\x01"),
        loI4("\x00\x00\x00\x01"),
        loI4("\x00\x00\x00\x01"),
        lo_err, // the reader: a failed read
        loI4("\x00\x00\x00\x00"), // truncate(5)
        // A transaction aborted: open is still sent (the server refuses it).
        lo_err,
        msg('E', "SERROR\x00VERROR\x00C25P02\x00Mcurrent transaction is aborted\x00\x00") ++ msg('Z', "E"),
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    // import outside a transaction sends nothing.
    var r0: std.Io.Reader = .fixed("x");
    try testing.expectError(error.NotInTransaction, lo.import(c, &r0, 0));
    _ = try c.exec("BEGIN", .{});
    const obj = try lo.open(c, 42, .{});
    try testing.expectEqual(@as(i64, 9), try obj.seek(-3, .end));
    try testing.expectEqual(@as(i64, 2), try obj.seek(2, .current));
    var two: [2]u8 = undefined;
    try testing.expectEqual(@as(usize, 2), try obj.read(&two));
    try obj.write(big);
    try obj.write("q");
    var wr = obj.writer(&.{});
    var parts = [_][]const u8{ "ab", "c" };
    try wr.interface.writeVecAll(&parts);
    var splat = [_][]const u8{"d"};
    try wr.interface.writeSplatAll(&splat, 2);
    var rbuf: [4]u8 = undefined;
    var rd = obj.reader(&rbuf);
    try testing.expectError(error.ReadFailed, rd.interface.takeByte());
    try testing.expectEqual(@as(?lo.Error, error.ServerError), rd.err);
    try obj.truncate(5);
    try testing.expectError(error.ServerError, lo.open(c, 9, .{}));
    try testing.expectEqual(conn.TransactionStatus.in_error, c.transactionStatus());
    try testing.expectError(error.ServerError, lo.open(c, 9, .{ .read = false, .write = true }));
    const calls = try sentCalls(&p, testing.allocator);
    defer testing.allocator.free(calls);
    const head = "P BEGIN\nB\n" ++
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 0000002a 00040000 r1\n" ++
        "P SELECT pg_catalog.lo_lseek64($1, $2, $3)\nB f1 00000007 fffffffffffffffd 00000002 r1\n" ++
        "P SELECT pg_catalog.lo_lseek64($1, $2, $3)\nB f1 00000007 0000000000000002 00000001 r1\n" ++
        "P SELECT pg_catalog.loread($1, $2)\nB f1 00000007 00000002 r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 ";
    try testing.expectStringStartsWith(calls, head);
    const tail = "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 7a r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 71 r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 6162 r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 63 r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 64 r1\n" ++
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000007 64 r1\n" ++
        "P SELECT pg_catalog.loread($1, $2)\nB f1 00000007 00000004 r1\n" ++
        "P SELECT pg_catalog.lo_truncate64($1, $2)\nB f1 00000007 0000000000000005 r1\n" ++
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 00000009 00040000 r1\n" ++
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 00000009 00020000 r1\n";
    try testing.expectStringEndsWith(calls, tail);
    // The first lowrite carried exactly max_chunk bytes.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x10\x00\x00zzzz") != null);
}

test "libpq's lo_* calls as sent, and their failures: creat/create/lseek/truncate64 -1 or 0, import and export when a step fails" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const L = conn.libpq;
    const data: [8193]u8 = @splat('d');
    const A = Answers(&.{
        trust_ok,
        lo_err,                                          lo_err,                   lo_err,                   lo_err,                   lo_err, // creat, create, lseek, lseek64, truncate64
        // import of 8193 bytes with an OID: create, open, two writes, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2a"), loI4("\x00\x00\x00\x00"), loI4("\x00\x00\x20\x00"), loI4("\x00\x00\x00\x01"), loI4("\x00\x00\x00\x00"),
        lo_err, // import: creat fails
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2b"), lo_err, // import: open fails
        // import from a failing reader: creat, open, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2c"), loI4("\x00\x00\x00\x00"),
        loI4("\x00\x00\x00\x00"),
        // import: the close fails.
                               loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2d"),
        loI4("\x00\x00\x00\x00"),                        loI4("\x00\x00\x00\x01"),
        lo_err,
        lo_err, // export: open fails
        loI4("\x00\x00\x00\x00"), lo_err, // export: the read fails (no close)
        loI4("\x00\x00\x00\x00"), loBytes("xy"), loI4("\x00\x00\x00\x00"), // export to a failing writer: open, read, close
        loI4("\x00\x00\x00\x00"), loBytes(""), lo_err, // export: the close fails
        lo_err, // a refusal after a server error keeps only the refusal
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectEqual(@as(u32, 0), try L.loCreat(c, 0x60000));
    try testing.expectEqual(@as(u32, 0), try L.loCreate(c, 9));
    try testing.expectEqual(@as(i32, -1), try L.loLseek(c, 3, -1, 2));
    try testing.expectEqual(@as(i64, -1), try L.loLseek64(c, 3, 5, 1));
    try testing.expectEqual(@as(i32, -1), try L.loTruncate64(c, 3, 7));
    var r1: std.Io.Reader = .fixed(&data);
    try testing.expectEqual(@as(u32, 42), try L.loImport(c, &r1, 42));
    var r2: std.Io.Reader = .fixed("x");
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &r2, 0));
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &r2, 0));
    var failing: std.Io.Reader = .failing;
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &failing, 0));
    try testing.expectEqualStrings("could not read the data to import\n", L.errorMessage(c));
    var r3: std.Io.Reader = .fixed("x");
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &r3, 0));
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &sink.writer));
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &sink.writer));
    var full: [1]u8 = undefined;
    var small: Writer = .fixed(&full);
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &small));
    try testing.expectEqualStrings("could not write the exported data\n", L.errorMessage(c));
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &sink.writer));
    try testing.expectEqual(@as(i32, -1), try L.loOpen(c, 9, 0x40000));
    try testing.expectEqual(@as(i32, -1), try L.loTruncate(c, 0, @as(usize, std.math.maxInt(i32)) + 1));
    try testing.expectEqualStrings("argument of lo_truncate exceeds integer range\n", L.errorMessage(c));
    // After the stream ends: -1, not an error.
    try testing.expectEqual(@as(i32, -1), try L.loClose(c, 0));
    try testing.expectEqual(@as(i32, -1), try L.loClose(c, 0));
    const calls = try sentCalls(&p, testing.allocator);
    defer testing.allocator.free(calls);
    const want = "P SELECT pg_catalog.lo_creat($1)\nB f1 00060000 r1\n" ++
        "P SELECT pg_catalog.lo_create($1)\nB f1 00000009 r1\n" ++
        "P SELECT pg_catalog.lo_lseek($1, $2, $3)\nB f1 f1 f1 00000003 ffffffff 00000002 r1\n" ++
        "P SELECT pg_catalog.lo_lseek64($1, $2, $3)\nB f1 f1 f1 00000003 0000000000000005 00000001 r1\n" ++
        "P SELECT pg_catalog.lo_truncate64($1, $2)\nB f1 f1 00000003 0000000000000007 r1\n" ++
        "P SELECT pg_catalog.lo_create($1)\nB f1 0000002a r1\n" ++
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 f1 0000002a 00020000 r1\n";
    try testing.expectStringStartsWith(calls, want);
    // 8192 then 1: libpq's buffer.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x00\x20\x00dddd") != null);
    var counts: [3]usize = .{ 0, 0, 0 };
    var it = std.mem.splitScalar(u8, calls, '\n');
    while (it.next()) |l| {
        if (std.mem.eql(u8, l, "P SELECT pg_catalog.lo_close($1)")) counts[0] += 1;
        if (std.mem.eql(u8, l, "P SELECT pg_catalog.loread($1, $2)")) counts[1] += 1;
        if (std.mem.eql(u8, l, "P SELECT pg_catalog.lo_creat($1)")) counts[2] += 1;
    }
    // close: import ×3 (8193, failing reader, failing close), export ×2
    // (failing writer, failing close); the read failures send no close.
    // Of the two closes after the stream's end the first is sent (its reply
    // never comes), the second refused on the broken connection.
    try testing.expectEqual(@as(usize, 6), counts[0]);
    try testing.expectEqual(@as(usize, 3), counts[1]);
    try testing.expectEqual(@as(usize, 5), counts[2]);
}

test "escaping and the simple mode: the server's settings, refusals, libpq's error text rules" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const L = conn.libpq;
    // No client_encoding report at all: SQL_ASCII; standard_conforming_strings on.
    const A = Answers(&.{
        msg('R', "\x00\x00\x00\x00") ++ msg('S', "standard_conforming_strings\x00on\x00") ++ msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I"),
        msg('E', "SERROR\x00VERROR\x00C42P02\x00Mthere is no parameter $1\x00\x00") ++ msg('Z', "I"),
        msg('C', "SELECT 1\x00") ++ msg('Z', "I"),
        msg('C', "SET\x00") ++ msg('Z', "I"),
        msg('S', "client_encoding\x00KLINGON\x00") ++ msg('C', "SET\x00") ++ msg('Z', "I"),
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectEqual(@as(?@import("encoding.zig").Encoding, .sql_ascii), c.clientEncoding());
    try testing.expect(c.standardConformingStrings());
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try c.escapeLiteral(&aw.writer, "\xff");
    try testing.expectEqualStrings("'\xff'", aw.written());
    const hex = try L.escapeByteaConn(c, testing.allocator, "\x01");
    defer testing.allocator.free(hex);
    try testing.expectEqualStrings("\\x01", hex);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), try L.escapeStringConn(c, buf[0..7], "a\\'\x00z", null));
    try testing.expectEqualStrings("a\\''", buf[0..4]);
    try testing.expectError(error.NoSpaceLeft, L.escapeStringConn(c, buf[0..6], "a\\'", null));
    // The simple mode: no arguments sends the text as it is (the server
    // answers for its $1); arguments go in with the server's string rules.
    try testing.expectError(error.ServerError, c.exec("SELECT $1", .{ .mode = .simple }));
    _ = try c.exec("SELECT '\\' $1 '", .{ .mode = .simple, .values = &.{"v"} });
    try testing.expectError(error.InvalidArgument, c.exec("SELECT $1", .{ .mode = .simple, .values = &.{"ab"}, .formats = &.{.binary} }));
    try testing.expectError(error.EmbeddedNul, c.exec("SELECT $1\x00", .{ .mode = .simple, .values = &.{"v"} }));
    // "auto": the environment's locale codeset (none here: SQL_ASCII).
    try testing.expectEqual(@as(i32, 0), try L.setClientEncoding(c, "auto"));
    try testing.expectEqual(@as(i32, 0), try L.setClientEncoding(c, "KLINGON"));
    try testing.expectError(error.InvalidArgument, c.exec("SELECT $1", .{ .mode = .simple, .values = &.{"v"} }));
    // libpq's shape with an unknown encoding: SQL_ASCII, \xff is a byte.
    var failed = true;
    _ = try L.escapeStringConn(c, &buf, "\xff", &failed);
    try testing.expect(!failed);
    try testing.expectEqual(@as(i32, 1), L.mblen("\xe2\x82\xac", 99));
    // A successful escape after a failed one clears the text.
    try testing.expect(L.validServerEncoding("LATIN1\x00x") == 8 and L.validServerEncoding("nope") == -1 and L.validServerEncodingId(7) == 0);
    const calls = try sentCalls(&p, testing.allocator);
    defer testing.allocator.free(calls);
    try testing.expectEqualStrings("Q SELECT $1\nQ SELECT '\\'  'v'  '\nQ set client_encoding to 'SQL_ASCII'\nQ set client_encoding to 'KLINGON'\n", calls);
}

test "libpq's escape calls clear the error text, unless a command is in flight" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const L = conn.libpq;
    const A = Answers(&.{ trust_ok, msg('E', "SERROR\x00VERROR\x00C42601\x00Mboom\x00\x00") ++ msg('Z', "I") });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectEqual(@as(?[]u8, null), try L.escapeIdentifier(c, testing.allocator, "\xff"));
    const ok = (try L.escapeIdentifier(c, testing.allocator, "x")).?;
    testing.allocator.free(ok);
    try testing.expectEqualStrings("", L.errorMessage(c));
    try L.sendQuery(c, "SELECT boom");
    var r = (try L.getResult(c)).?;
    r.deinit();
    // The command is not finished (its null result not taken): kept.
    try testing.expectEqual(@as(?[]u8, null), try L.escapeLiteral(c, testing.allocator, "\xff"));
    try testing.expectEqualStrings("ERROR:  boom\ninvalid multibyte character\n", L.errorMessage(c));
}

test "large objects: malformed answers, the remaining arguments as sent, and failures keep libpq's text" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const lo = @import("largeobject.zig");
    const L = conn.libpq;
    const col4 = "\x00\x00\x00\x00\x00\x00" ++ lo_int4 ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x01";
    const two_cols = parsed_bound ++ msg('T', "\x00\x02a\x00" ++ col4 ++ "b\x00" ++ col4) ++ msg('D', "\x00\x02\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T");
    const two_rows = parsed_bound ++ msg('T', "\x00\x01a\x00" ++ col4) ++ msg('D', "\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00") ++ msg('D', "\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00") ++ msg('C', "SELECT 2\x00") ++ msg('Z', "T");
    const big = try testing.allocator.alloc(u8, 64 * 1024 + 1);
    defer testing.allocator.free(big);
    @memset(big, 'b');
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ msg('n', "") ++ msg('C', "BEGIN\x00") ++ msg('Z', "T"),
        loI4("\x00\x00\x00\x00"), // open
        two_rows, // truncate: two rows
        two_cols, // close: two int4 columns
        loI4("\x00\x00\x00\x04"), // tell64 answered with four bytes
        loI4("\x00\x07"), // lowrite answered with two bytes
        loBytes(""), // a read with a buffer over max_chunk
        lo_err, // the writer: a failed write
        // import of 64 KiB + 1: create, open (write only), two writes, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2a"),
        loI4("\x00\x00\x00\x01"),
        loI4("\x00\x01\x00\x00"),
        loI4("\x00\x00\x00\x01"),
        loI4("\x00\x00\x00\x00"),
        // exportTo: open (read only), read (end), close.
        loI4("\x00\x00\x00\x02"),
        loBytes(""),
        loI4("\x00\x00\x00\x00"),
        // libpq's shape.
        two_rows, two_cols, // lo_open: two rows, two columns → -1
        loBytes(""), // lo_read with a 5-byte buffer
        lo_err, // lo_write fails
        loI4("\x00\x00\x00\x00"),                        lo_err, // lo_truncate(7), then a failing one
        // lo_import of exactly 8192 bytes: creat, open, one write, close.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2b"), loI4("\x00\x00\x00\x00"),
        loI4("\x00\x00\x20\x00"),                        loI4("\x00\x00\x00\x00"),
        // lo_import from a failing reader whose close fails too.
        loReply(lo_oid, "\x00\x04", "\x00\x00\x00\x2c"), loI4("\x00\x00\x00\x00"),
        lo_err,
        // lo_export to a failing writer whose close fails too.
                                                 loI4("\x00\x00\x00\x00"),
        loBytes("xy"),                                   lo_err,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    _ = try c.exec("BEGIN", .{});
    const obj = try lo.open(c, 42, .{});
    try testing.expectError(error.ProtocolViolation, obj.truncate(0));
    try testing.expectError(error.ProtocolViolation, obj.close());
    try testing.expectError(error.ProtocolViolation, obj.tell());
    try testing.expectError(error.ProtocolViolation, obj.write("x"));
    const huge = try testing.allocator.alloc(u8, lo.max_chunk + 10);
    defer testing.allocator.free(huge);
    try testing.expectEqual(@as(usize, 0), try obj.read(huge));
    var wr = obj.writer(&.{});
    try testing.expectError(error.WriteFailed, wr.interface.writeAll("x"));
    try testing.expectEqual(@as(?lo.Error, error.ServerError), wr.err);
    var r: std.Io.Reader = .fixed(big);
    try testing.expectEqual(@as(u32, 42), try lo.import(c, &r, 0));
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    try lo.exportTo(c, 7, &sink.writer);
    try testing.expectEqual(@as(i32, -1), try L.loOpen(c, 1, 0x40000));
    try testing.expectEqual(@as(i32, -1), try L.loOpen(c, 1, 0x40000));
    var five: [5]u8 = undefined;
    try testing.expectEqual(@as(i32, 0), try L.loRead(c, 3, &five));
    try testing.expectEqual(@as(i32, -1), try L.loWrite(c, 3, "w"));
    try testing.expectEqual(@as(i32, 0), try L.loTruncate(c, 3, 7));
    try testing.expectEqual(@as(i32, -1), try L.loTruncate(c, 3, 7));
    const exact: [8192]u8 = @splat('e');
    var r2: std.Io.Reader = .fixed(&exact);
    try testing.expectEqual(@as(u32, 43), try L.loImport(c, &r2, 0));
    var failing: std.Io.Reader = .failing;
    try testing.expectEqual(@as(u32, 0), try L.loImport(c, &failing, 0));
    try testing.expectEqualStrings("could not read the data to import\n", L.errorMessage(c));
    var one: [1]u8 = undefined;
    var small: Writer = .fixed(&one);
    try testing.expectEqual(@as(i32, -1), try L.loExport(c, 9, &small));
    try testing.expectEqualStrings("could not write the exported data\n", L.errorMessage(c));
    try testing.expectEqual(@as(i32, 1), L.mblenBounded("\xe2\x82\xac", 99));
    const calls = try sentCalls(&p, testing.allocator);
    defer testing.allocator.free(calls);
    for ([_][]const u8{
        "B f1 00000000 0000000000000000 r1\n", // truncate(0) on fd 0
        "P SELECT pg_catalog.lowrite($1, $2)\nB f1 00000001 62 r1\n", // the import's last byte
        "P SELECT pg_catalog.loread($1, $2)\nB f1 00000000 00100000 r1\n", // capped at max_chunk
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 0000002a 00020000 r1\n", // import: write only
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 00000007 00040000 r1\n", // exportTo: read only
        "P SELECT pg_catalog.loread($1, $2)\nB f1 f1 00000003 00000005 r1\n",
        "P SELECT pg_catalog.lo_truncate($1, $2)\nB f1 f1 00000003 00000007 r1\n",
        "P SELECT pg_catalog.lo_creat($1)\nB f1 00060000 r1\n", // lo_import: INV_READ | INV_WRITE
        "P SELECT pg_catalog.lo_open($1, $2)\nB f1 f1 00000009 00040000 r1\n", // lo_export: INV_READ
    }) |want| {
        testing.expect(std.mem.indexOf(u8, calls, want) != null) catch |e| {
            std.debug.print("missing: {s}\n", .{want});
            return e;
        };
    }
    // The 64 KiB + 1 import: two lowrite (65536, 1); the 8192-byte one: one
    // lowrite, no empty one after it.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x00\x01\x00\x00bbbb") != null);
    try testing.expectEqual(@as(usize, 0), std.mem.count(u8, calls, "B f1 f1 00000000  r1"));
}

test "tracing: Config.tracer from the startup packet on; libpq's trace, its flags and untrace" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const tr = @import("trace.zig");
    var cfg_text: Writer.Allocating = .init(testing.allocator);
    defer cfg_text.deinit();
    var lt: tr.LibpqText = .{ .w = &cfg_text.writer, .flags = .{ .suppress_timestamps = true } };
    const A = Answers(&.{
        trust_ok,
        msg('C', "SELECT 0\x00") ++ msg('Z', "I"),
        msg('C', "SET\x00") ++ msg('Z', "I"),
        msg('C', "SELECT 1\x00") ++ msg('Z', "I"),
    });
    var p = A.pipe();
    defer p.deinit();
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .tracer = lt.tracer() }, null);
    defer c.close();
    const L = conn.libpq;
    var r0 = try L.exec(c, "SELECT 0");
    r0.deinit();
    // libpq's trace replaces the configured tracer; flags 0 until set (timestamps on).
    var text: Writer.Allocating = .init(testing.allocator);
    defer text.deinit();
    try L.trace(c, &text.writer);
    L.setTraceFlags(c, 3);
    var r1 = try L.exec(c, "SET a = 1");
    r1.deinit();
    L.untrace(c);
    L.setTraceFlags(c, 0); // nothing: the trace is off
    var r2 = try L.exec(c, "SELECT 1");
    r2.deinit();
    try testing.expectEqualStrings("F\t14\tQuery\t \"SET a = 1\"\nB\t8\tCommandComplete\t \"SET\"\nB\t5\tReadyForQuery\t I\n", text.written());
    // The configured tracer saw the startup and the two other commands.
    try testing.expectStringStartsWith(cfg_text.written(), "F\t27\tStartupMessage\t 3 0 \"user\" \"u\" \"database\" \"u\"\nB\t8\tAuthenticationOk\n");
    try testing.expect(std.mem.indexOf(u8, cfg_text.written(), "B\t8\tAuthenticationOk\n") != null);
    try testing.expect(std.mem.indexOf(u8, cfg_text.written(), "BackendKeyData\t 12345 '\\x01\\x02\\x03\\x04'\n") != null);
    try testing.expect(std.mem.indexOf(u8, cfg_text.written(), "Query\t \"SELECT 0\"") != null);
    try testing.expect(std.mem.indexOf(u8, cfg_text.written(), "Query\t \"SELECT 1\"") != null);
    try testing.expect(std.mem.indexOf(u8, cfg_text.written(), "SET a") == null);
}

/// A tracer that lists the query and connect events, one line each.
const EventLog = struct {
    out: Writer.Allocating,
    durations_ok: bool = true,

    fn tracer(l: *EventLog) @import("trace.zig").Tracer {
        return .{ .ctx = l, .event = ev };
    }

    fn ev(ctx: ?*anyopaque, e: @import("trace.zig").Event) void {
        const l: *EventLog = @ptrCast(@alignCast(ctx.?));
        const w = &l.out.writer;
        switch (e) {
            .message, .char_response => {},
            .connect_start => |s| w.print("CS {s} {d}\n", .{ s.host, s.port }) catch {},
            .connect_end => |x| {
                w.print("CE {s} {t}\n", .{ x.host, x.attempt.outcome }) catch {};
                if (x.attempt.address != null and x.duration_ns == 0) l.durations_ok = false;
            },
            .query_start => |s| w.print("QS {t} {s} {s}\n", .{ s.kind, s.sql orelse "-", s.statement orelse "-" }) catch {},
            .query_end => |x| {
                switch (x.outcome) {
                    .server_error => |st| w.print("QE {t} error {s}", .{ x.kind, if (st) |*code| code[0..] else "-" }) catch {},
                    else => w.print("QE {t} {t}", .{ x.kind, x.outcome }) catch {},
                }
                w.print(" rows={d} statements={d} tag={s}\n", .{ x.rows, x.statements, x.tag }) catch {};
                if (x.duration_ns == 0) l.durations_ok = false;
            },
        }
    }
};

test "tracing: query start and end (rows, statements, tag, outcome, duration) and connect attempts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: EventLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        parsed_bound ++ rd_id_name ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ msg('Z', "I") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ msg('Z', "I") ++
        msg('C', "SET\x00") ++ msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error\x00P8\x00\x00") ++ msg('Z', "I") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++
        msg('E', "SERROR\x00VERROR\x00C23505\x00Mduplicate\x00\x00") ++ msg('Z', "I") ++
        parsed_bound ++ rd_id_name ++ row_1_ann);
    defer p.deinit();
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .tracer = log.tracer() }, null);
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        while (try rows.next()) |_| {}
    }
    _ = try c.exec("INSERT INTO t VALUES (1)", .{});
    {
        var res = try c.simpleQuery("SET a = 1; SELECT 1 FRM t; SELECT 2", .{});
        defer res.deinit();
        _ = try res.next();
        try testing.expectError(error.ServerError, res.next());
    }
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("SELECT 2", .{});
        try b.sync();
        while (try b.next()) |_| {}
    }
    {
        var rows = try c.query("SELECT id, name FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        try testing.expectError(error.ConnectionLost, rows.next());
    }
    // Refused before anything is sent: no event.
    try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
    c.close();
    try testing.expectEqualStrings(
        \\CS 127.0.0.1 5432
        \\CE 127.0.0.1 connected
        \\QS extended SELECT id, name FROM t -
        \\QE extended ok rows=2 statements=1 tag=SELECT 2
        \\QS extended INSERT INTO t VALUES (1) -
        \\QE extended ok rows=0 statements=1 tag=INSERT 0 1
        \\QS simple SET a = 1; SELECT 1 FRM t; SELECT 2 -
        \\QE simple error 42601 rows=0 statements=1 tag=SET
        \\QS extended INSERT INTO t VALUES (1) -
        \\QS extended INSERT INTO t VALUES (1) -
        \\QS extended SELECT 2 -
        \\QE extended ok rows=0 statements=1 tag=INSERT 0 1
        \\QE extended error 23505 rows=0 statements=0 tag=
        \\QE extended pipeline_aborted rows=0 statements=0 tag=
        \\QS extended SELECT id, name FROM t -
        \\QE extended lost rows=1 statements=0 tag=
        \\
    , log.out.written());
    try testing.expect(log.durations_ok);
}

test "tracing: a prepared statement's run names the statement; a host skipped before connecting has an end only" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: EventLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok ++
        msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ msg('Z', "I") ++
        msg('2', "") ++ msg('n', "") ++ msg('C', "UPDATE 3\x00") ++ msg('Z', "I"));
    defer p.deinit();
    var parsed = try conninfo.parse(testing.allocator, "host=h1,127.0.0.1 port=99999,5432 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .tracer = log.tracer() }, null);
    defer c.close();
    var st = try c.prepare("UPDATE t SET a = 1", .{});
    defer st.deinit();
    try testing.expectEqualStrings("UPDATE 3", (try st.exec(.{})).tag());
    const want = try std.fmt.allocPrint(testing.allocator,
        \\CE h1 port_out_of_range
        \\CS 127.0.0.1 5432
        \\CE 127.0.0.1 connected
        \\QS extended - {s}
        \\QE extended ok rows=0 statements=1 tag=UPDATE 3
        \\
    , .{st.name()});
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, log.out.written());
}

test "passwords: MD5 as libpq builds it, SCRAM with the server's iteration count, the server's algorithm asked for, changePassword's statement" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const show = struct {
        fn reply(comptime v: []const u8) []const u8 {
            comptime var len: [4]u8 = undefined;
            comptime std.mem.writeInt(u32, &len, v.len, .big);
            return msg('T', "\x00\x01password_encryption\x00" ++ col_text) ++ msg('D', "\x00\x01" ++ len ++ v) ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
        }
    }.reply;
    const A = Answers(&.{
        trust_ok ++ msg('S', "scram_iterations\x00" ++ "1000\x00"),
        parsed_bound ++ show("scram-sha-256"), // encryptPassword(null)
        parsed_bound ++ show("md5") ++ parsed_bound ++ msg('n', "") ++ msg('C', "ALTER ROLE\x00") ++ msg('Z', "I"), // changePassword
        parsed_bound ++ show("crypt"), // an unknown algorithm
        show("on"), // libpq's shape: PQexec of the SHOW
        show("plain"),
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const md5 = try c.encryptPassword(testing.allocator, "s3cret", "alice", .md5);
    defer testing.allocator.free(md5);
    try testing.expectEqualStrings("md58213e4d0d5792b064442db7988e9f4c4", md5);
    const scram = try c.encryptPassword(testing.allocator, "s3cret", "alice", null);
    defer testing.allocator.free(scram);
    try testing.expectStringStartsWith(scram, "SCRAM-SHA-256$1000:");
    try testing.expectEqual(@as(usize, "SCRAM-SHA-256$1000:".len + 24 + 1 + 44 + 1 + 44), scram.len);
    try c.changePassword("Bob \"B\"", "pw");
    try testing.expectError(error.UnknownPasswordAlgorithm, c.encryptPassword(testing.allocator, "x", "y", null));
    const L = conn.libpq;
    const on = (try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", null)).?;
    defer testing.allocator.free(on);
    try testing.expectEqualStrings("md58213e4d0d5792b064442db7988e9f4c4", on);
    try testing.expectEqual(@as(?[]u8, null), try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", null));
    try testing.expectEqualStrings("unrecognized password encryption algorithm \"plain\"\n", L.errorMessage(c));
    try testing.expectEqual(@as(?[]u8, null), try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "SCRAM-SHA-256"));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "ALTER USER \"Bob \"\"B\"\"\" PASSWORD 'md5") != null);
}

const OAuthHook = struct {
    calls: usize = 0,
    issuer: [64]u8 = undefined,
    issuer_len: usize = 0,
    scope: [16]u8 = undefined,
    scope_len: usize = 0,
    secret: [16]u8 = undefined,
    secret_len: ?usize = null,
    token: ?[]const u8 = "tok-123",

    fn hook(h: *OAuthHook) @import("oauth.zig").TokenHook {
        return .{ .ctx = h, .token = give };
    }

    fn give(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: @import("oauth.zig").TokenRequest) std.mem.Allocator.Error!?[]u8 {
        const h: *OAuthHook = @ptrCast(@alignCast(ctx.?));
        h.calls += 1;
        @memcpy(h.issuer[0..req.issuer.len], req.issuer);
        h.issuer_len = req.issuer.len;
        if (req.client_secret) |sec| {
            @memcpy(h.secret[0..sec.len], sec);
            h.secret_len = sec.len;
        }
        if (req.scope) |sc| {
            @memcpy(h.scope[0..sc.len], sc);
            h.scope_len = sc.len;
        }
        return if (h.token) |t| try gpa.dupe(u8, t) else null;
    }
};

fn oauthConnect(io: std.Io, p: *Pipe, info: []const u8, h: *OAuthHook) !*conn.Conn {
    var parsed = try conninfo.parse(testing.allocator, info);
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    return tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .oauth_token = h.hook() }, null);
}

const sasl_oauth = msg('R', "\x00\x00\x00\x0aOAUTHBEARER\x00\x00");
inline fn saslContinue(comptime data: []const u8) []const u8 {
    comptime {
        return msg('R', "\x00\x00\x00\x0b" ++ data);
    }
}
const discovery_json = "{\"status\":\"invalid_token\",\"scope\":\"db\",\"openid-configuration\":\"https://issuer.example/.well-known/openid-configuration\"}";

test "OAuth: discovery on the first connection, the hook's token on a second one to the same host" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, sasl_oauth ++ saslContinue(discovery_json));
    p.read_fails = true;
    p.data2 = sasl_oauth ++ trust_ok;
    defer p.deinit();
    var h: OAuthHook = .{};
    const c = try oauthConnect(io, &p, "host=db user=u sslmode=disable hostaddr=192.0.2.1 oauth_issuer=https://issuer.example oauth_client_id=cid", &h);
    defer c.close();
    try testing.expectEqual(@as(usize, 2), p.dials);
    try testing.expectEqual(@as(usize, 1), h.calls);
    try testing.expectEqualStrings("https://issuer.example", h.issuer[0..h.issuer_len]);
    try testing.expectEqualStrings("db", h.scope[0..h.scope_len]);
    // The discovery request, the \x01 answer to its error result, then the
    // bearer token on the second connection.
    try testing.expect(std.mem.indexOf(u8, p.written.items, "OAUTHBEARER\x00\x00\x00\x00\x0bn,,\x01auth=\x01\x01") != null);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "OAUTHBEARER\x00\x00\x00\x00\x19n,,\x01auth=Bearer tok-123\x01\x01") != null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, p.written.items, "OAUTHBEARER"));
    try testing.expect(std.mem.indexOf(u8, p.written.items, "\x01\x01p\x00\x00\x00\x05\x01") != null);
}

test "OAuth: a token at once for a well-known issuer; a refused token is answered with \\x01 and the server's error ends it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, sasl_oauth ++ saslContinue("{\"status\":\"invalid_token\"}") ++
        msg('E', "SFATAL\x00VFATAL\x00C28000\x00MOAuth bearer authentication failed\x00\x00"));
    defer p.deinit();
    var h: OAuthHook = .{};
    try testing.expectError(error.ServerError, oauthConnect(io, &p, "host=db user=u sslmode=disable hostaddr=192.0.2.1 oauth_issuer=https://issuer.example/.well-known/openid-configuration oauth_client_id=cid oauth_scope=mine", &h));
    try testing.expectEqual(@as(usize, 1), h.calls);
    try testing.expectEqualStrings("mine", h.scope[0..h.scope_len]);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "Bearer tok-123") != null);
    // The SASLResponse "\x01".
    try testing.expect(std.mem.endsWith(u8, p.written.items, "p\x00\x00\x00\x05\x01"));
}

test "OAuth refusals: another issuer's discovery, no configuration, another status, no token, require_auth, SCRAM listed first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const base = "host=db user=u sslmode=disable hostaddr=192.0.2.1";
    const Case = struct { []const u8, []const u8, anyerror, ?[]const u8 };
    const cases = [_]Case{
        .{ sasl_oauth ++ saslContinue("{\"status\":\"invalid_token\",\"openid-configuration\":\"https://evil.example/.well-known/openid-configuration\"}"), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.OAuthIssuerMismatch, "tok" },
        .{ sasl_oauth, " oauth_issuer=https://issuer.example", error.OAuthNotConfigured, "tok" },
        .{ sasl_oauth ++ saslContinue("{\"status\":\"invalid_request\"}"), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.OAuthTokenRejected, "tok" },
        .{ sasl_oauth ++ saslContinue("{\"status\":\"invalid_token\"}"), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.OAuthNoDiscovery, "tok" },
        .{ sasl_oauth ++ saslContinue(discovery_json), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.OAuthNoToken, null },
        .{ sasl_oauth ++ saslContinue("[]"), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.OAuthErrorResultInvalid, "tok" },
        .{ sasl_oauth, " oauth_issuer=https://issuer.example oauth_client_id=cid require_auth=scram-sha-256", error.AuthMethodNotAllowed, "tok" },
        // SCRAM listed first: SCRAM is chosen (and needs a password).
        .{ msg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00OAUTHBEARER\x00\x00"), " oauth_issuer=https://issuer.example oauth_client_id=cid", error.PasswordRequired, "tok" },
    };
    for (cases) |cs| {
        var p: Pipe = .init(testing.allocator, cs[0]);
        defer p.deinit();
        var h: OAuthHook = .{ .token = cs[3] };
        const info = try std.mem.concat(testing.allocator, u8, &.{ base, cs[1] });
        defer testing.allocator.free(info);
        testing.expectError(cs[2], oauthConnect(io, &p, info, &h)) catch |e| {
            std.debug.print("case {s}\n", .{cs[1]});
            return e;
        };
    }
}

// ── password helpers, libpq's trace calls and the connect-time wiring ───────

const pw_md5_alice = "md58213e4d0d5792b064442db7988e9f4c4"; // "md5" ++ hex(MD5("s3cret" ++ "alice"))
const pw_md5_bob = "md5140d76045ee1449edc268ece0c889dd8"; // "md5" ++ hex(MD5("pw" ++ "Bob \"B\""))
const a50: [50]u8 = @splat('a');
const a60: [60]u8 = @splat('a');
const a64: [64]u8 = @splat('a');
const a65: [65]u8 = @splat('a');

/// The answer to `show password_encryption`: one text column, one row per value.
fn showRows(comptime rows: []const []const u8) []const u8 {
    comptime {
        var out: []const u8 = msg('T', "\x00\x01password_encryption\x00" ++ col_text);
        for (rows) |v| out = out ++ msg('D', "\x00\x01" ++ be32(v.len) ++ v);
        return out ++ msg('C', "SHOW\x00") ++ ok_ready;
    }
}

/// The same with two columns and one row.
fn showWide(comptime a: []const u8, comptime b: []const u8) []const u8 {
    comptime {
        return msg('T', "\x00\x02password_encryption\x00" ++ col_text ++ "other\x00" ++ col_text) ++
            msg('D', "\x00\x02" ++ be32(a.len) ++ a ++ be32(b.len) ++ b) ++ msg('C', "SHOW\x00") ++ ok_ready;
    }
}

const show_denied = msg('E', "SERROR\x00VERROR\x00C42501\x00Mpermission denied\x00\x00") ++ ok_ready;

test "password algorithm names: off and on are md5, an unknown or differently cased name is none" {
    const P = conn.Conn.PasswordAlgorithm;
    try testing.expectEqual(@as(?P, .md5), P.fromName("md5"));
    try testing.expectEqual(@as(?P, .md5), P.fromName("on"));
    try testing.expectEqual(@as(?P, .md5), P.fromName("off"));
    try testing.expectEqual(@as(?P, .scram_sha_256), P.fromName("scram-sha-256"));
    try testing.expectEqual(@as(?P, null), P.fromName("SCRAM-SHA-256"));
    try testing.expectEqual(@as(?P, null), P.fromName(""));
}

test "encryptPasswordConn with the algorithm named: no round trip, a NUL ends each text, the error text is this call's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const A = Answers(&.{trust_ok});
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    const named = (try L.encryptPasswordConn(c, testing.allocator, "s3cret\x00zzz", "alice\x00zzz", "md5\x00xx")).?;
    defer testing.allocator.free(named);
    try testing.expectEqualStrings(pw_md5_alice, named);
    const off = (try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "off")).?;
    defer testing.allocator.free(off);
    try testing.expectEqualStrings(pw_md5_alice, off);
    // The algorithm was given: nothing was asked of the server.
    var tags: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), p.sentTags(&tags).len);
    // An unknown name: null and its text; a second one replaces the first.
    try testing.expectEqual(@as(?[]u8, null), try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "plain"));
    try testing.expectEqualStrings("unrecognized password encryption algorithm \"plain\"\n", L.errorMessage(c));
    try testing.expectEqual(@as(?[]u8, null), try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "SCRAM-SHA-256"));
    try testing.expectEqualStrings("unrecognized password encryption algorithm \"SCRAM-SHA-256\"\n", L.errorMessage(c));
    // A call that succeeds leaves no text.
    const ok = (try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "md5")).?;
    defer testing.allocator.free(ok);
    try testing.expectEqualStrings("", L.errorMessage(c));
}

fn scramWith(io: std.Io, comptime iterations: ?[]const u8) ![]u8 {
    const extra: []const u8 = if (iterations) |v| msg('S', "scram_iterations\x00" ++ v ++ "\x00") else "";
    const startup_with = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++ extra ++
        msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
    const A = Answers(&.{startup_with});
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    return c.encryptPassword(testing.allocator, "s3cret", "alice", .scram_sha_256);
}

test "SCRAM secrets: 4096 iterations unless the server reports a usable count; a fresh salt each time" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{
        .{ @as(?[]const u8, null), "SCRAM-SHA-256$4096:" }, // not reported
        .{ @as(?[]const u8, "abc"), "SCRAM-SHA-256$4096:" }, // not a number
        .{ @as(?[]const u8, "0"), "SCRAM-SHA-256$4096:" }, // zero is no count
        .{ @as(?[]const u8, "1"), "SCRAM-SHA-256$1:" }, // one is a count
    }) |cs| {
        const s = try scramWith(io, cs[0]);
        defer testing.allocator.free(s);
        try testing.expectStringStartsWith(s, cs[1]);
    }
    const s1 = try scramWith(io, "1");
    defer testing.allocator.free(s1);
    const s2 = try scramWith(io, "1");
    defer testing.allocator.free(s2);
    try testing.expect(!std.mem.eql(u8, s1, s2));
}

fn encryptViaShow(io: std.Io, comptime reply: []const u8) anyerror![]u8 {
    const A = Answers(&.{ trust_ok, parsed_bound ++ reply });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    return c.encryptPassword(testing.allocator, "s3cret", "alice", null);
}

test "encryptPassword asking the server: one column, one row, a value that fits; anything else is refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try testing.expectError(error.UnexpectedShowResult, encryptViaShow(io, showWide("md5", "x"))); // two columns
    try testing.expectError(error.UnexpectedShowResult, encryptViaShow(io, showRows(&.{ "md5", "md5" }))); // two rows
    try testing.expectError(error.UnexpectedShowResult, encryptViaShow(io, showRows(&.{}))); // no row
    try testing.expectError(error.UnknownPasswordAlgorithm, encryptViaShow(io, showRows(&.{&a64})));
    try testing.expectError(error.UnknownPasswordAlgorithm, encryptViaShow(io, showRows(&.{&a65}))); // longer than any name, however long
    const md5 = try encryptViaShow(io, showRows(&.{"md5"}));
    defer testing.allocator.free(md5);
    try testing.expectEqualStrings(pw_md5_alice, md5);
}

const LibpqEnc = struct {
    out: ?[]u8,
    text: []u8,

    fn deinit(r: LibpqEnc) void {
        if (r.out) |o| testing.allocator.free(o);
        testing.allocator.free(r.text);
    }
};

fn libpqEncrypt(io: std.Io, comptime reply: []const u8) !LibpqEnc {
    const A = Answers(&.{ trust_ok, reply });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const out = try conn.libpq.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", null);
    errdefer if (out) |o| testing.allocator.free(o);
    return .{ .out = out, .text = try testing.allocator.dupe(u8, conn.libpq.errorMessage(c)) };
}

test "libpq's encryptPasswordConn asking the server: a value ends at a NUL; a failed SHOW, a wrong shape, a long value are null with libpq's text" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        const r = try libpqEncrypt(io, showRows(&.{"md5\x00junk"}));
        defer r.deinit();
        try testing.expectEqualStrings(pw_md5_alice, r.out.?);
    }
    {
        // The server's refusal is the result's; this call adds no shape text.
        const r = try libpqEncrypt(io, show_denied);
        defer r.deinit();
        try testing.expectEqual(@as(?[]u8, null), r.out);
        try testing.expect(std.mem.indexOf(u8, r.text, "unexpected shape") == null);
    }
    const shape = "unexpected shape of result set returned for SHOW\n";
    {
        const r = try libpqEncrypt(io, showRows(&.{ "md5", "md5" }));
        defer r.deinit();
        try testing.expectEqual(@as(?[]u8, null), r.out);
        try testing.expect(std.mem.indexOf(u8, r.text, shape) != null);
    }
    {
        const r = try libpqEncrypt(io, showWide("md5", "x"));
        defer r.deinit();
        try testing.expectEqual(@as(?[]u8, null), r.out);
        try testing.expect(std.mem.indexOf(u8, r.text, shape) != null);
    }
    {
        // 50 bytes are the longest value read: then it is just not a name.
        const r = try libpqEncrypt(io, showRows(&.{&a50}));
        defer r.deinit();
        try testing.expectEqual(@as(?[]u8, null), r.out);
        try testing.expectEqualStrings("unrecognized password encryption algorithm \"" ++ a50 ++ "\"\n", r.text);
    }
    {
        const r = try libpqEncrypt(io, showRows(&.{&a60}));
        defer r.deinit();
        try testing.expectEqual(@as(?[]u8, null), r.out);
        try testing.expectEqualStrings("\"password_encryption\" value too long\n", r.text);
    }
}

test "changePassword, native and libpq's: the user and the secret each in its place, nothing left allocated" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alter = msg('C', "ALTER ROLE\x00") ++ ok_ready;
    const A = Answers(&.{
        trust_ok,
        parsed_bound ++ showRows(&.{"md5"}), // native: the SHOW
        parsed_bound ++ msg('n', "") ++ alter, // native: the ALTER
        showRows(&.{"md5"}), // libpq: the SHOW
        alter, // libpq: the ALTER
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try c.changePassword("Bob \"B\"", "pw");
    var r = (try conn.libpq.changePassword(c, "Bob \"B\"", "pw")).?;
    defer r.deinit();
    try testing.expectEqual(Status.command_ok, r.status);
    const stmt = "ALTER USER \"Bob \"\"B\"\"\" PASSWORD '" ++ pw_md5_bob ++ "'";
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, p.written.items, stmt));
}

fn failingRandom(_: ?*anyopaque, _: []u8) std.Io.RandomSecureError!void {
    return error.EntropyUnavailable;
}

test "an Io without entropy: no SCRAM secret and libpq's text for it; MD5 needs none" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt = threaded.io().vtable.*;
    vt.randomSecure = failingRandom;
    const io: std.Io = .{ .userdata = threaded.io().userdata, .vtable = &vt };
    const A = Answers(&.{trust_ok});
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectError(error.RandomUnavailable, c.encryptPassword(testing.allocator, "s3cret", "alice", .scram_sha_256));
    const md5 = try c.encryptPassword(testing.allocator, "s3cret", "alice", .md5);
    defer testing.allocator.free(md5);
    try testing.expectEqualStrings(pw_md5_alice, md5);
    const L = conn.libpq;
    try testing.expectEqual(@as(?[]u8, null), try L.encryptPasswordConn(c, testing.allocator, "s3cret", "alice", "scram-sha-256"));
    try testing.expectEqualStrings("could not encrypt password: could not generate random salt\n", L.errorMessage(c));
}

/// A buffered writer that keeps only what was flushed to it.
const RecWriter = struct {
    w: Writer = undefined,
    buf: [4096]u8 = undefined,
    got: std.ArrayList(u8) = .empty,

    fn init(r: *RecWriter) void {
        r.w = .{ .buffer = &r.buf, .vtable = &.{ .drain = drain } };
    }

    fn deinit(r: *RecWriter) void {
        r.got.deinit(testing.allocator);
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const r: *RecWriter = @fieldParentPtr("w", w);
        r.got.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            r.got.appendSlice(testing.allocator, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| r.got.appendSlice(testing.allocator, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }
};

fn countEvent(ctx: ?*anyopaque, _: @import("trace.zig").Event) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "libpq's trace: a second trace and untrace flush the writer, timestamps are on, flags count only while it is on" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var r1: RecWriter = .{};
    r1.init();
    defer r1.deinit();
    var r2: RecWriter = .{};
    r2.init();
    defer r2.deinit();
    var other: usize = 0;
    const A = Answers(&.{
        trust_ok,
        msg('C', "SELECT 0\x00") ++ ok_ready,
        msg('C', "SELECT 1\x00") ++ ok_ready,
    });
    var p = A.pipe();
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    const L = conn.libpq;
    try L.trace(c, &r1.w);
    var q0 = try L.exec(c, "SELECT 0");
    q0.deinit();
    // Tracing again ends the first trace, its writer flushed.
    try L.trace(c, &r2.w);
    try testing.expect(std.mem.indexOf(u8, r1.got.items, "\tF\t13\tQuery\t \"SELECT 0\"\n") != null);
    // A timestamp is on by default: "YYYY-MM-DD HH:MM:SS.uuuuuu", a tab, the line.
    const ts = r1.got.items;
    try testing.expect(ts.len > 27);
    for ([_]usize{ 0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25 }) |i| try testing.expect(std.ascii.isDigit(ts[i]));
    const seps = [_]struct { usize, u8 }{ .{ 4, '-' }, .{ 7, '-' }, .{ 10, ' ' }, .{ 13, ':' }, .{ 16, ':' }, .{ 19, '.' }, .{ 26, '\t' } };
    for (seps) |sp| try testing.expectEqual(sp[1], ts[sp[0]]);
    var q1 = try L.exec(c, "SELECT 1");
    q1.deinit();
    L.untrace(c);
    try testing.expect(std.mem.indexOf(u8, r2.got.items, "\tF\t13\tQuery\t \"SELECT 1\"\n") != null);
    // The trace is off: another tracer is in place, and the flags are not its.
    try c.setTracer(.{ .ctx = &other, .event = countEvent });
    L.setTraceFlags(c, 3);
    try testing.expect(!c.libpq_trace.?.flags.suppress_timestamps);
    try testing.expect(!c.libpq_trace.?.flags.regress_mode);
}

test "a connect that fails after its tracer was installed frees the tracer's state" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const tr = @import("trace.zig");
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    var lt: tr.LibpqText = .{ .w = &sink.writer, .flags = .{ .suppress_timestamps = true } };
    var p: Pipe = .init(testing.allocator, msg('E', "SFATAL\x00VFATAL\x00C28000\x00Mnope\x00\x00"));
    defer p.deinit();
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    try testing.expectError(error.ServerError, tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .tracer = lt.tracer() }, null));
    try testing.expect(std.mem.indexOf(u8, sink.written(), "StartupMessage") != null);
}

test "messages larger than the read buffer reach the tracer as whole messages" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Seen = struct {
        big: usize = 0,

        fn event(ctx: ?*anyopaque, e: @import("trace.zig").Event) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (e) {
                .message => |m| if (m.direction == .backend and m.payload.len >= n_big) {
                    s.big += 1;
                },
                else => {},
            }
        }
    };
    var seen: Seen = .{};
    const hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var p: Pipe = .init(testing.allocator, big_script);
    defer p.deinit();
    p.read_fails = true;
    const cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .tracer = .{ .ctx = &seen, .event = Seen.event } };
    const c = try conn.connect(testing.allocator, io, &cfg, null);
    defer c.close();
    try bigRound(c);
    // The RowDescription, the DataRow and the ErrorResponse.
    try testing.expectEqual(@as(usize, 3), seen.big);
}

test "the tracer sees SSLRequest and the server's one-byte answer before the startup packet" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const tr = @import("trace.zig");
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    var lt: tr.LibpqText = .{ .w = &sink.writer, .flags = .{ .suppress_timestamps = true } };
    // The text does not show an untagged packet's direction: record it too.
    const Both = struct {
        lt: *tr.LibpqText,
        dirs: [3]u8 = undefined,
        n: usize = 0,
        fn ev(ctx: ?*anyopaque, e: tr.Event) void {
            const b: *@This() = @ptrCast(@alignCast(ctx.?));
            if (b.n < b.dirs.len) {
                b.dirs[b.n] = switch (e) {
                    .message => |m| if (m.direction == .frontend) 'F' else 'B',
                    .char_response => 'c',
                    .query_start, .query_end, .connect_start, .connect_end => return,
                };
                b.n += 1;
            }
            const t = b.lt.tracer();
            t.event(t.ctx, e);
        }
    };
    var both: Both = .{ .lt = &lt };
    const A = Answers(&.{ "N", trust_ok });
    var p = A.pipe();
    defer p.deinit();
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=prefer");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .tracer = tr.Tracer{ .ctx = &both, .event = Both.ev } }, null);
    defer c.close();
    // 80877103 is 1234, 5679 as the protocol documentation writes it.
    try testing.expectStringStartsWith(sink.written(), "F\t8\tSSLRequest\t 1234 5679\nB\t1\tSSLResponse\t N\nF\t");
    try testing.expectEqualStrings("FcF", &both.dirs);
}

test "OAuth: the client secret reaches the hook; the first connection is closed before the second; no session is left on the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, sasl_oauth ++ saslContinue(discovery_json));
    p.read_fails = true;
    p.data2 = sasl_oauth ++ trust_ok;
    defer p.deinit();
    var h: OAuthHook = .{};
    const c = try oauthConnect(io, &p, "host=db user=u sslmode=disable hostaddr=192.0.2.1 oauth_issuer=https://issuer.example oauth_client_id=cid oauth_client_secret=shh", &h);
    try testing.expectEqualStrings("shh", h.secret[0..h.secret_len.?]);
    try testing.expectEqual(@as(usize, 2), p.dials);
    // The first transport was closed when its connection was given up for the token.
    try testing.expectEqual(@as(usize, 1), p.closed);
    try testing.expect(c.oauth_session == null);
    c.close();
    try testing.expectEqual(@as(usize, 2), p.closed);
}

// ── P2.5 mutation wave ───────────────────────────────────────────────────────

/// A transport whose writer has no buffer the connection can see and keeps
/// what it is given until flushed (as one that buffers below the `Writer`
/// interface does): only a flush sends a request.
const HeldWriter = struct {
    p: *Pipe,
    held: std.ArrayList(u8) = .empty,
    flushes: usize = 0,
    w: Writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain, .flush = flush } },

    fn dialer(h: *HeldWriter) conn.Dialer {
        return .{ .ctx = h, .dial = dial };
    }

    fn dial(ctx: ?*anyopaque, io: std.Io, target: conn.DialTarget, read_buffer: []u8, write_buffer: []u8) conn.DialError!conn.Transport {
        const h: *HeldWriter = @ptrCast(@alignCast(ctx.?));
        var t = try Pipe.dial(h.p, io, target, read_buffer, write_buffer);
        t.writer = &h.w;
        return t;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const h: *HeldWriter = @fieldParentPtr("w", w);
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            h.held.appendSlice(h.p.gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| h.held.appendSlice(h.p.gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    fn flush(w: *Writer) Writer.Error!void {
        const h: *HeldWriter = @fieldParentPtr("w", w);
        h.flushes += 1;
        h.p.written.appendSlice(h.p.gpa, h.held.items) catch return error.WriteFailed;
        h.held.clearRetainingCapacity();
    }
};

test "a batch's queries before a sync point are flushed before their reply is read, also through a writer that shows no buffered bytes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The query's reply (asked for by a Flush), then the sync point's.
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready);
    defer p.deinit();
    var h: HeldWriter = .{ .p = &p };
    defer h.held.deinit(testing.allocator);
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = h.dialer() }, null);
    defer c.close();
    var b = try c.batch(.{});
    try b.query("INSERT INTO t VALUES (1)", .{});
    const item = (try b.next()).?;
    try testing.expectEqualStrings("INSERT 0 1", item.complete.tag());
    // The query and the Flush that asks for its reply reached the server
    // before the reply was read: nothing is held back.
    try testing.expectEqual(@as(usize, 0), h.held.items.len);
    try testing.expect(std.mem.indexOf(u8, p.written.items, "INSERT INTO t VALUES (1)") != null);
    try testing.expect(std.mem.endsWith(u8, p.written.items, "H\x00\x00\x00\x04"));
    b.deinit();
}

// ── GSS through a provider (P2.7c) ───────────────────────────────────────────

/// A GSS-API stand-in: the first step gives "tok1", the server's "srv1"
/// completes the context (mutual authentication); anything else fails.
const MockGss = struct {
    starts: usize = 0,
    target_buf: [64]u8 = undefined,
    target_len: usize = 0,
    delegate: bool = false,
    steps: usize = 0,
    deinits: usize = 0,
    /// The first step already completes the context (no server token).
    one_step: bool = false,
    fail_step: ?usize = null,
    creds: bool = true,
    encryption: bool = false,
    /// The provider's credentials are there at the first look only.
    creds_vanish: bool = false,
    creds_calls: usize = 0,
    /// `start` fails with this.
    start_err: ?gss_api.Error = null,

    fn provider(m: *MockGss) gss_api.Provider {
        return .{ .ctx = m, .has_credentials = hasCreds, .start = start };
    }
    fn hasCreds(ctx: ?*anyopaque) bool {
        const m: *MockGss = @ptrCast(@alignCast(ctx.?));
        m.creds_calls += 1;
        return m.creds and !(m.creds_vanish and m.creds_calls > 1);
    }
    fn start(ctx: ?*anyopaque, _: std.mem.Allocator, t: gss_api.Target) gss_api.Error!gss_api.Context {
        const m: *MockGss = @ptrCast(@alignCast(ctx.?));
        m.starts += 1;
        if (m.start_err) |e| return e;
        @memcpy(m.target_buf[0..t.service_host.len], t.service_host);
        m.target_len = t.service_host.len;
        m.delegate = t.delegate;
        m.encryption = t.encryption;
        return .{ .ptr = m, .vtable = &vtable };
    }
    const vtable: gss_api.Context.VTable = .{ .step = step, .wrap = wrap, .unwrap = unwrap, .max_plain = maxPlain, .deinit = deinit };
    fn step(ptr: *anyopaque, gpa: std.mem.Allocator, server_token: ?[]const u8) gss_api.Error!gss_api.Step {
        const m: *MockGss = @ptrCast(@alignCast(ptr));
        m.steps += 1;
        if (m.fail_step == m.steps) return error.GssFailed;
        if (server_token) |tok| {
            if (!std.mem.eql(u8, tok, "srv1")) return error.GssFailed;
            return .{ .complete = true };
        }
        return .{ .token = try gpa.dupe(u8, "tok1"), .complete = m.one_step };
    }
    /// "W" in front is the seal; a token without it is not confidential.
    fn wrap(_: *anyopaque, gpa: std.mem.Allocator, plain: []const u8) gss_api.Error![]u8 {
        const out = try gpa.alloc(u8, plain.len + 1);
        out[0] = 'W';
        @memcpy(out[1..], plain);
        return out;
    }
    fn unwrap(_: *anyopaque, gpa: std.mem.Allocator, tok: []const u8) gss_api.Error![]u8 {
        if (tok.len == 0 or tok[0] != 'W') return error.GssFailed;
        return gpa.dupe(u8, tok[1..]);
    }
    fn maxPlain(_: *anyopaque, max: usize) usize {
        return max;
    }
    fn deinit(ptr: *anyopaque) void {
        const m: *MockGss = @ptrCast(@alignCast(ptr));
        m.deinits += 1;
    }
};

fn gssConnect(io: std.Io, p: *Pipe, info: []const u8, m: *MockGss) !*conn.Conn {
    var parsed = try conninfo.parse(testing.allocator, info);
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    return tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .gss = m.provider() }, null);
}

const gss_req = msg('R', "\x00\x00\x00\x07");
const gss_cont = msg('R', "\x00\x00\x00\x08srv1");

test "GSS: the provider's tokens go out as GSSResponse, the server's come back, the target is krbsrvname@host" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=db.example.com hostaddr=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m);
        try testing.expect(c.used_gss and !c.used_password);
        c.close();
        try testing.expectEqualStrings("postgres@db.example.com", m.target_buf[0..m.target_len]);
        try testing.expect(!m.delegate);
        try testing.expectEqual(@as(usize, 2), m.steps);
        try testing.expectEqual(@as(usize, 1), m.deinits);
        try testing.expect(std.mem.indexOf(u8, p.written.items, "p\x00\x00\x00\x08tok1") != null);
        // The step that completes the context has no token: no empty GSSResponse follows.
        try testing.expect(std.mem.indexOf(u8, p.written.items, "p\x00\x00\x00\x04") == null);
    }
    {
        // krbsrvname, gssdelegation, and SSPI asked for: the same exchange.
        var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x09") ++ gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable krbsrvname=svc gssdelegation=1", &m);
        // SSPI counts as GSS authentication (PQconnectionUsedGSSAPI).
        try testing.expect(c.used_gss);
        c.close();
        try testing.expectEqualStrings("svc@127.0.0.1", m.target_buf[0..m.target_len]);
        try testing.expect(m.delegate);
    }
}

test "GSS: AuthenticationOk before the context is established is refused; a continuation out of turn is a violation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, gss_req ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.GssIncomplete, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m));
        try testing.expectEqual(@as(usize, 1), m.deinits);
    }
    {
        // A continuation with no GSS exchange started.
        var p: Pipe = .init(testing.allocator, gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.ProtocolViolation, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m));
        try testing.expectEqual(@as(usize, 0), m.starts);
    }
    {
        // A continuation after the context was established.
        var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{ .one_step = true };
        try testing.expectError(error.ProtocolViolation, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m));
    }
    {
        // Established at the first step: OK may follow at once.
        var p: Pipe = .init(testing.allocator, gss_req ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{ .one_step = true };
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m);
        c.close();
    }
}

test "GSS: the provider's failure ends the connect; require_auth and a missing provider refuse first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]usize{ 1, 2 }) |at| {
        var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{ .fail_step = at };
        try testing.expectError(error.GssFailed, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable", &m));
        try testing.expectEqual(@as(usize, 1), m.deinits);
    }
    {
        var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.AuthMethodNotAllowed, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable require_auth=scram-sha-256", &m));
        try testing.expectEqual(@as(usize, 0), m.starts);
    }
    {
        var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
        defer p.deinit();
        try testing.expectError(error.AuthMethodUnsupported, connectPipe(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=disable"));
    }
}

test "PQconnectionUsedPassword / PQconnectionUsedGSSAPI: a password asked for and sent; trust neither" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x03") ++ trust_ok);
        defer p.deinit();
        const c = try connectPipe(io, &p, "host=127.0.0.1 user=u password=pw sslmode=disable gssencmode=disable");
        defer c.close();
        try testing.expect(c.used_password and !c.used_gss);
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        const c = try connectPipe(io, &p, "host=127.0.0.1 user=u password=pw sslmode=disable gssencmode=disable");
        defer c.close();
        try testing.expect(!c.used_password and !c.used_gss);
    }
}

// ── GSS encryption (gssencmode, P2.7c) ───────────────────────────────────────

fn gssPacket(comptime tok: []const u8) []const u8 {
    const out = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, tok.len, .big);
        break :blk len ++ tok[0..tok.len].*;
    };
    return &out;
}

/// The plaintext of the client's wrapped packets in `written`, from `at`.
fn unwrapClient(a: std.mem.Allocator, written: []const u8, at: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i = at;
    while (i + 4 <= written.len) {
        const len = std.mem.readInt(u32, written[i..][0..4], .big);
        const tok = written[i + 4 ..][0..len];
        try testing.expectEqual(@as(u8, 'W'), tok[0]);
        try out.appendSlice(a, tok[1..]);
        i += 4 + len;
    }
    try testing.expectEqual(written.len, i);
    return out.toOwnedSlice(a);
}

const gssenc_request = "\x00\x00\x00\x08\x04\xd2\x16\x30";
const insert_reply = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready;

test "gssencmode: GSSENCRequest first, the context over length-prefixed tokens, then every message wrapped both ways" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const server = comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok) ++ gssPacket("W" ++ insert_reply));
    var p: Pipe = .init(testing.allocator, server);
    p.read_fails = true;
    p.splits = &.{ 1, 1 + 8 };
    defer p.deinit();
    var m: MockGss = .{};
    const c = try gssConnect(io, &p, "host=db hostaddr=127.0.0.1 user=u sslmode=require", &m);
    try testing.expect(c.gssEncInUse() and c.used_gss and !c.sslInUse());
    try testing.expect(m.encryption);
    try testing.expectEqualStrings("postgres@db", m.target_buf[0..m.target_len]);
    try testing.expect(!m.delegate);
    const done = try c.exec("INSERT INTO t VALUES (1)", .{});
    try testing.expectEqualStrings("INSERT 0 1", done.tag());
    c.close();
    try testing.expectEqualSlices(u8, comptime (gssenc_request ++ gssPacket("tok1")), p.written.items[0..16]);
    const plain = try unwrapClient(testing.allocator, p.written.items, 16);
    defer testing.allocator.free(plain);
    // The startup packet, the query, Terminate: all inside the packets.
    try testing.expect(std.mem.indexOf(u8, plain, "user\x00u\x00") != null);
    try testing.expect(std.mem.indexOf(u8, plain, "INSERT INTO t VALUES (1)") != null);
    try testing.expect(std.mem.endsWith(u8, plain, "X\x00\x00\x00\x04"));
    try testing.expectEqual(@as(usize, 1), m.deinits);
}

test "gssencmode: AuthenticationOk inside the encryption satisfies require_auth=gss, as in libpq" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const server = comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok));
    var p: Pipe = .init(testing.allocator, server);
    p.read_fails = true;
    p.splits = &.{ 1, 1 + 8 };
    defer p.deinit();
    var m: MockGss = .{};
    const c = try gssConnect(io, &p, "host=db hostaddr=127.0.0.1 user=u sslmode=require require_auth=gss", &m);
    try testing.expect(c.gssEncInUse() and c.used_gss);
    c.close();
}

test "gssencmode: 'N' goes on with the next method on the same connection; required, it fails" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, "N" ++ trust_ok);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m);
        try testing.expect(!c.gssEncInUse() and !c.used_gss);
        c.close();
        try testing.expectEqual(@as(usize, 1), p.dials);
        // The GSSENCRequest was on the wire before its answer was read.
        try testing.expectEqual(@as(?usize, gssenc_request.len), p.first_read_saw);
        try testing.expectEqualSlices(u8, gssenc_request, p.written.items[0..8]);
    }
    {
        var p: Pipe = .init(testing.allocator, "N" ++ trust_ok);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.GssEncryptionRequired, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m));
    }
}

test "gssencmode: 'E' and a refused exchange try the next method on a new connection; another answer, or bytes behind 'G', fail" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_][]const u8{ "E", "G" ++ "E\x00\x00\x00\x10SFATAL\x00" }) |first| {
        var p: Pipe = .init(testing.allocator, first);
        p.read_fails = true;
        p.splits = &.{1};
        p.data2 = trust_ok;
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m);
        try testing.expect(!c.gssEncInUse());
        // The first connection is closed before the second is used.
        try testing.expectEqual(@as(usize, 1), p.closed);
        c.close();
        try testing.expectEqual(@as(usize, 2), p.dials);
        try testing.expectEqual(@as(usize, 2), p.closed);
    }
    {
        var p: Pipe = .init(testing.allocator, "X" ++ trust_ok);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.GssInvalidResponse, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m));
    }
    {
        // 'G' and more in the same read: sent before encryption.
        var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1")));
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.UnencryptedDataAfterGssResponse, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m));
    }
}

test "gssencmode: not tried without credentials; required without a provider, or over a Unix socket, it fails before anything is sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        var m: MockGss = .{ .creds = false };
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m);
        c.close();
        try testing.expect(!std.mem.startsWith(u8, p.written.items, gssenc_request));
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        try testing.expectError(error.GssEncryptionRequired, connectPipe(io, &p, "host=127.0.0.1 user=u gssencmode=require"));
        try testing.expectEqual(@as(usize, 0), p.dials);
    }
    {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.GssEncryptionRequired, gssConnect(io, &p, "host=/tmp user=u gssencmode=require", &m));
    }
}

test "gssencmode: required, with credentials, over TCP: the context is established; krbsrvname and gssdelegation reach the provider" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok)));
    p.read_fails = true;
    p.splits = &.{1};
    defer p.deinit();
    var m: MockGss = .{};
    const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require krbsrvname=svc gssdelegation=1", &m);
    defer c.close();
    try testing.expect(c.gssEncInUse() and c.used_gss);
    try testing.expectEqualStrings("svc@127.0.0.1", m.target_buf[0..m.target_len]);
    try testing.expect(m.delegate);
}

test "gssencmode: required, and the credentials gone when the attempt looks again, it fails as required" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    var m: MockGss = .{ .creds_vanish = true };
    try testing.expectError(error.GssEncryptionRequired, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m));
    try testing.expectEqual(@as(usize, 0), p.written.items.len);
}

test "gssencmode: a failed exchange is the connect's error when no method is left; its connection is closed and its context freed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { server: []const u8, fail_step: ?usize, want: anyerror };
    const cases = [_]Case{
        // The provider fails at the first step.
        .{ .server = "G", .fail_step = 1, .want = error.GssFailed },
        // The connection ends after the client's token.
        .{ .server = "G", .fail_step = null, .want = error.ConnectionLost },
        // An ErrorResponse instead of the server's token.
        .{ .server = "G" ++ "E\x00\x00\x00\x10SFATAL\x00", .fail_step = null, .want = error.GssHandshakeRefused },
        // A token longer than a handshake packet.
        .{ .server = "G" ++ "\x00\x01\x00\x00", .fail_step = null, .want = error.ProtocolViolation },
    };
    inline for (cases) |cs| {
        var p: Pipe = .init(testing.allocator, cs.server);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{ .fail_step = cs.fail_step };
        try testing.expectError(cs.want, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m));
        try testing.expectEqual(@as(usize, 1), p.closed);
        try testing.expectEqual(@as(usize, 1), m.deinits);
    }
}

test "gssencmode: a provider that cannot start for want of memory ends the connect, the connection closed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, "G");
    p.read_fails = true;
    p.splits = &.{1};
    defer p.deinit();
    var m: MockGss = .{ .start_err = error.OutOfMemory };
    try testing.expectError(error.OutOfMemory, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m));
    try testing.expectEqual(@as(usize, 1), p.dials);
    try testing.expectEqual(@as(usize, 1), p.closed);
}

test "gssencmode: 'E' with nothing else to try fails as required, the connection closed; 'N' with bytes behind it is a violation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, "E");
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.GssEncryptionRequired, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m));
        try testing.expectEqual(@as(usize, 1), p.closed);
    }
    {
        var p: Pipe = .init(testing.allocator, "N" ++ trust_ok);
        defer p.deinit();
        var m: MockGss = .{};
        try testing.expectError(error.ProtocolViolation, gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m));
    }
}

test "gssencmode: the tracer sees GSSENCRequest and the server's one-byte answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const tr = @import("trace.zig");
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    var lt: tr.LibpqText = .{ .w = &sink.writer, .flags = .{ .suppress_timestamps = true } };
    var p: Pipe = .init(testing.allocator, "N" ++ trust_ok);
    p.read_fails = true;
    p.splits = &.{1};
    defer p.deinit();
    var m: MockGss = .{};
    var parsed = try conninfo.parse(testing.allocator, "host=127.0.0.1 user=u sslmode=disable");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    const c = try tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .gss = m.provider(), .tracer = lt.tracer() }, null);
    defer c.close();
    try testing.expectStringStartsWith(sink.written(), "F\t8\tGSSENCRequest\t 1234 5680\nB\t1\tGSSENCResponse\t N\nF\t");
}

test "gssencmode: a connection that failed after its context closes it; the next method starts with no GSS stream" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The server refuses the startup inside the encrypted stream.
    const refusal = msg('E', "SFATAL\x00C28000\x00Mno pg_hba.conf entry\x00\x00");
    var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ refusal)));
    p.read_fails = true;
    p.splits = &.{1};
    p.data2 = trust_ok;
    defer p.deinit();
    var m: MockGss = .{};
    const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable", &m);
    try testing.expect(!c.gssEncInUse() and !c.used_gss);
    try testing.expectEqual(@as(usize, 2), p.dials);
    try testing.expectEqual(@as(usize, 1), p.closed);
    try testing.expectEqual(@as(usize, 1), m.deinits);
    c.close();
    try testing.expectEqual(@as(usize, 2), p.closed);
}

test "GSS: the target host is host, else hostaddr, else localhost (PQhost), for authentication and for encryption" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hosts_addr = [_]conn.Config.Host{.{ .hostaddr = "127.0.0.1" }};
    const hosts_none = [_]conn.Config.Host{.{}};
    const Case = struct { hosts: []const conn.Config.Host, want: []const u8 };
    const cases = [_]Case{
        .{ .hosts = &hosts_addr, .want = "postgres@127.0.0.1" },
        .{ .hosts = &hosts_none, .want = "postgres@localhost" },
    };
    for (cases) |cs| {
        {
            // Authentication: the exchange over the startup.
            var p: Pipe = .init(testing.allocator, gss_req ++ gss_cont ++ trust_ok);
            defer p.deinit();
            var m: MockGss = .{};
            const cfg: conn.Config = .{ .hosts = cs.hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .gss = m.provider() };
            const c = try conn.connect(testing.allocator, io, &cfg, null);
            c.close();
            try testing.expectEqualStrings(cs.want, m.target_buf[0..m.target_len]);
        }
        {
            // Encryption: before the startup.
            var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok)));
            p.read_fails = true;
            p.splits = &.{1};
            defer p.deinit();
            var m: MockGss = .{};
            const cfg: conn.Config = .{ .hosts = cs.hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .gss = m.provider(), .gss_enc_mode = .require };
            const c = try conn.connect(testing.allocator, io, &cfg, null);
            c.close();
            try testing.expect(m.encryption);
            try testing.expectEqualStrings(cs.want, m.target_buf[0..m.target_len]);
        }
    }
}

test "GSS: a continuation after another authentication began is a violation, not a GSS step" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x03") ++ gss_cont ++ trust_ok);
    defer p.deinit();
    var m: MockGss = .{};
    try testing.expectError(error.ProtocolViolation, gssConnect(io, &p, "host=127.0.0.1 user=u password=pw sslmode=disable gssencmode=disable", &m));
    try testing.expectEqual(@as(usize, 0), m.starts);
}

const notice_wait = std.crypto.tls.max_ciphertext_len + (1 << 16) - 5 - 16384;

/// The notification message 'A' of pid 7, channel "ch", payload "hi".
const notification = msg('A', "\x00\x00\x00\x07ch\x00hi\x00");

test "gssencmode: packets already received count as buffered messages; a packet that does not unwrap breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok) ++ gssPacket("W" ++ notification)));
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m);
        defer c.close();
        var n = (try c.nextNotification()).?;
        defer n.deinit(testing.allocator);
        try testing.expectEqualStrings("ch", n.channel);
        try testing.expectEqualStrings("hi", n.payload);
        try testing.expect(!c.broken);
    }
    {
        var p: Pipe = .init(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok) ++ gssPacket("plain")));
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m);
        defer c.close();
        try testing.expect(!c.broken);
        _ = try c.nextNotification();
        try testing.expect(c.broken);
    }
}

/// `plain` as packets of at most `chunk` plaintext bytes, appended to `out`.
fn wrapInto(out: *std.ArrayList(u8), plain: []const u8, chunk: usize) !void {
    var rest = plain;
    while (rest.len > 0) {
        const k = @min(rest.len, chunk);
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(k + 1), .big);
        try out.appendSlice(testing.allocator, &len);
        try out.append(testing.allocator, 'W');
        try out.appendSlice(testing.allocator, rest[0..k]);
        rest = rest[k..];
    }
}

test "gssencmode: a message the read buffer can hold beside a whole packet is waited for; a larger one is read as it comes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A NoticeResponse of `payload` bytes, of which four packets arrive.
    for ([_]struct { payload: usize, waited: bool }{
        .{ .payload = notice_wait, .waited = true },
        .{ .payload = notice_wait + 1, .waited = false },
    }) |cs| {
        var notice: std.ArrayList(u8) = .empty;
        defer notice.deinit(testing.allocator);
        try notice.append(testing.allocator, 'N');
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(cs.payload + 4), .big);
        try notice.appendSlice(testing.allocator, &len);
        try notice.appendSlice(testing.allocator, "SNOTICE\x00M");
        try notice.appendNTimes(testing.allocator, 'x', cs.payload - 11);
        try notice.appendSlice(testing.allocator, "\x00\x00");
        try testing.expectEqual(5 + cs.payload, notice.items.len);
        var server: std.ArrayList(u8) = .empty;
        defer server.deinit(testing.allocator);
        try server.appendSlice(testing.allocator, comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok)));
        try wrapInto(&server, notice.items[0 .. 4 * 16000], 16000);
        var p: Pipe = .init(testing.allocator, server.items);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, "host=127.0.0.1 user=u sslmode=disable gssencmode=require", &m);
        defer c.close();
        // The sizes the thresholds were worked out from: header, the read buffer, a packet.
        try testing.expectEqual(@as(usize, notice_wait + 5 + 16384), c.reader().buffer.len);
        _ = c.nextNotification() catch {};
        // Waited for: the rest may still come. Read as it arrives: the stream ended mid-message.
        try testing.expectEqual(!cs.waited, c.broken);
    }
}

const both_open = msg('W', "\x01\x00\x00");

test "mutation 2026-12-03: CopyBoth.poll with a message buffered returns at once; with the stream over it reports it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1") ++ msg('d', "w2"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
    defer cb.deinit();
    try testing.expectEqualStrings("w1", (try cb.next()).?);
    // w2 is here whole: true without touching the transport.
    try testing.expect(try cb.poll(.fromMilliseconds(5)));
    try testing.expect(!c.broken);
    try testing.expectEqualStrings("w2", (try cb.next()).?);
    // Nothing buffered and the transport at its end: poll says so (true) and the connection is broken.
    try testing.expect(try cb.poll(.fromMilliseconds(5)));
    try testing.expect(c.broken);
}

test "mutation 2026-12-03: CopyBoth.poll after the server's end is true even when the COPY was left by another call" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1") ++ msg('c', "") ++
        msg('C', "START_REPLICATION\x00") ++ ok_ready ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
    defer cb.deinit();
    try testing.expectEqualStrings("w1", (try cb.next()).?);
    try testing.expectEqual(@as(?[]const u8, null), try cb.next());
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    try testing.expect(cb.gen != c.cursor_gen);
    // The stream is over for this COPY: it says so, whatever the connection did since.
    try testing.expect(try cb.poll(null));
}

test "mutation 2026-12-03: CopyBoth.poll waits only in COPY OUT and COPY BOTH" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const AsyncStatus = @import("query.zig").AsyncStatus;
    // Each state over a transport with nothing more to give: a state that waits meets its end
    // (the connection is broken), a state that does not is answered at once.
    inline for (.{ .{ AsyncStatus.copy_out, true }, .{ AsyncStatus.copy_in, false }, .{ AsyncStatus.idle, false } }) |case| {
        var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        c.m.status = case[0];
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expectEqual(case[1], c.broken);
        c.m.status = .copy_both; // for the deinit
    }
}

test "mutation 2026-12-03: CopyBoth.poll with the connection broken sends nothing; a failing send breaks it and ends the poll" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try cb.writer().writeAll("status-buffered");
        c.broken = true;
        try testing.expect(try cb.poll(null));
        try testing.expect(std.mem.indexOf(u8, p.written.items, "status-buffered") == null);
    }
    {
        // What this side buffered cannot be sent.
        var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try cb.writer().writeAll("status");
        p.fail_writes = true;
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(c.broken);
    }
    {
        // What the connection itself buffered cannot be sent.
        var p: Pipe = .init(testing.allocator, trust_ok ++ both_open ++ msg('d', "w1"));
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try c.writer().writeAll("zz");
        p.fail_writes = true;
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(c.broken);
    }
}

/// A CopyData header announcing 1 MiB (more than any read buffer waits
/// for), then the first 100 bytes of it.
const large_partial = blk: {
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, (1 << 20) + 4, .big);
    break :blk "d" ++ len ++ @as([100]u8, @splat('x'));
};

test "mutation 2026-12-04: CopyBoth.poll with a message too large to wait for returns as soon as it starts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const head = trust_ok ++ both_open ++ msg('d', "w1");
    {
        // Already buffered: true at once, with no read (the next read would fail).
        var p: Pipe = .init(testing.allocator, head ++ large_partial);
        p.read_fails = true;
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        try testing.expect(c.reader().bufferedLen() == large_partial.len);
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(!c.broken);
    }
    {
        // Its start arrives during the wait: true, though it is not whole.
        var p: Pipe = .init(testing.allocator, head ++ large_partial);
        p.read_fails = true;
        p.splits = &.{head.len};
        defer p.deinit();
        const c = try pipeConn(io, &p);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        try testing.expectEqual(@as(usize, 0), c.reader().bufferedLen());
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(!c.broken);
        try testing.expectEqual(large_partial.len, c.reader().bufferedLen());
    }
}

test "mutation 2026-12-04: CopyBoth.poll over GSS encryption counts the packets received whole, before and after the wait" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const info = "host=127.0.0.1 user=u sslmode=disable gssencmode=require";
    const head = comptime ("G" ++ gssPacket("srv1") ++ gssPacket("W" ++ trust_ok) ++ gssPacket("W" ++ both_open ++ msg('d', "w1")));
    const w2 = comptime gssPacket("W" ++ msg('d', "w2"));
    {
        // w2's packet came with w1's, still sealed: unwrapped, it is a
        // message buffered, so no read (the next one would fail).
        var p: Pipe = .init(testing.allocator, head ++ w2);
        p.read_fails = true;
        p.splits = &.{1};
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, info, &m);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        try testing.expectEqual(w2.len, c.gss_stream.?.inner_r.bufferedLen());
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(!c.broken);
        try testing.expectEqualStrings("w2", (try cb.next()).?);
    }
    {
        // w2's packet arrives during the wait: unwrapped, it is buffered.
        var p: Pipe = .init(testing.allocator, head ++ w2);
        p.read_fails = true;
        p.splits = &.{ 1, head.len };
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, info, &m);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        try testing.expectEqual(@as(usize, 0), c.gss_stream.?.inner_r.bufferedLen());
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(!c.broken);
        try testing.expectEqualStrings("w2", (try cb.next()).?);
    }
    {
        // A packet that does not unwrap came with w1's: the connection is
        // broken and poll says so without waiting (the bytes after it are
        // not read).
        const bad = comptime gssPacket("Xnot sealed");
        var p: Pipe = .init(testing.allocator, head ++ bad ++ w2);
        p.read_fails = true;
        p.splits = &.{ 1, head.len + bad.len };
        defer p.deinit();
        var m: MockGss = .{};
        const c = try gssConnect(io, &p, info, &m);
        defer c.close();
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expectEqualStrings("w1", (try cb.next()).?);
        const read_before = p.tail.pos;
        try testing.expect(try cb.poll(.fromMilliseconds(5)));
        try testing.expect(c.broken);
        try testing.expectEqual(read_before, p.tail.pos);
    }
}

test "mutation 2026-12-03: Conn.configuredPassword is the connected host's, then the connection's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    var hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1", .password = "host-pw" }};
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .password = "global-pw", .tls = .{ .mode = .disable }, .dial = p.dialer() };
    var d: conn.Diagnostic = .{};
    const c = try conn.connect(testing.allocator, io, &cfg, &d);
    defer c.close();
    try testing.expectEqualStrings("host-pw", c.configuredPassword());
}

test "mutation 2026-12-03: Conn.host is the host, else the hostaddr, else localhost; an empty one counts as none" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { host: ?[]const u8, hostaddr: ?[]const u8, want: []const u8 };
    const cases = [_]Case{
        .{ .host = "db.example", .hostaddr = "10.0.0.9", .want = "db.example" },
        .{ .host = "", .hostaddr = "10.0.0.9", .want = "10.0.0.9" },
        .{ .host = null, .hostaddr = "10.0.0.9", .want = "10.0.0.9" },
        .{ .host = null, .hostaddr = "", .want = "localhost" },
        .{ .host = null, .hostaddr = null, .want = "localhost" },
    };
    for (cases) |case| {
        var p: Pipe = .init(testing.allocator, trust_ok);
        defer p.deinit();
        var hosts = [_]conn.Config.Host{.{ .host = case.host, .hostaddr = case.hostaddr }};
        var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer() };
        var d: conn.Diagnostic = .{};
        const c = try conn.connect(testing.allocator, io, &cfg, &d);
        defer c.close();
        try testing.expectEqualStrings(case.want, c.host());
    }
}

test "mutation 2026-12-03: Conn.status is bad once the connection broke" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectEqual(conn.Conn.Status.ok, c.status());
    // The server has said everything it will: the answer never comes.
    if (c.exec("SELECT 1", .{})) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(conn.Conn.Status.bad, c.status());
}

test "mutation 2026-12-03: a tracer set on a live connection gets the query ends too" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: EventLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    try c.setTracer(log.tracer());
    _ = try c.exec("SET a = 1", .{});
    c.close();
    try testing.expect(std.mem.indexOf(u8, log.out.written(), "QS extended SET a = 1 -\nQE extended ok rows=0 statements=1 tag=SET\n") != null);
}

/// A tracer that keeps the connect and query events' facts for assertions.
const FactLog = struct {
    out: Writer.Allocating,
    ce_dur: [4]u64 = @splat(0),
    ce_n: usize = 0,
    qe_dur: u64 = 0,

    fn tracer(l: *FactLog) @import("trace.zig").Tracer {
        return .{ .ctx = l, .event = ev };
    }

    fn ev(ctx: ?*anyopaque, e: @import("trace.zig").Event) void {
        const l: *FactLog = @ptrCast(@alignCast(ctx.?));
        const w = &l.out.writer;
        switch (e) {
            .message, .char_response => {},
            .connect_start => |s| w.print("CS {d} {s}\n", .{ s.host_index, s.host }) catch {},
            .connect_end => |x| {
                w.print("CE {s} {t} {d}\n", .{ x.host, x.attempt.outcome, x.attempt.host_index }) catch {};
                l.ce_dur[l.ce_n] = x.duration_ns;
                l.ce_n += 1;
            },
            .query_start => |s| w.print("QS {t} {s} {s}\n", .{ s.kind, s.sql orelse "-", s.statement orelse "-" }) catch {},
            .query_end => |x| l.qe_dur = x.duration_ns,
        }
    }
};

inline fn awakeNs(io: std.Io) i96 {
    return std.Io.Clock.awake.now(io).toNanoseconds();
}

test "mutation 2026-12-03: connect events name the host, its index and their own durations; a skipped host's is 0" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: FactLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok);
    defer p.deinit();
    var hosts = [_]conn.Config.Host{
        .{ .host = "skip.example", .port = .out_of_range },
        .{ .host = "db.example", .hostaddr = "127.0.0.1" },
    };
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .tracer = log.tracer() };
    var d: conn.Diagnostic = .{};
    const t0 = awakeNs(io);
    const c = try conn.connect(testing.allocator, io, &cfg, &d);
    const elapsed: u64 = @intCast(awakeNs(io) - t0);
    c.close();
    // The host entry's name (its host, not its hostaddr), its index.
    try testing.expectEqualStrings("CE skip.example port_out_of_range 0\nCS 1 db.example\nCE db.example connected 1\n", log.out.written());
    try testing.expectEqual(@as(usize, 2), log.ce_n);
    try testing.expectEqual(@as(u64, 0), log.ce_dur[0]);
    // Measured from the attempt's start: no longer than the whole connect.
    try testing.expect(log.ce_dur[1] > 0 and log.ce_dur[1] <= elapsed);
}

test "mutation 2026-12-03: a failed attempt's connect_end carries its duration" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: FactLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, msg('E', "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00"));
    defer p.deinit();
    var hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .tracer = log.tracer() };
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.ServerError, conn.connect(testing.allocator, io, &cfg, &d));
    try testing.expectEqual(@as(usize, 1), log.ce_n);
    try testing.expect(std.mem.indexOf(u8, log.out.written(), "CE 127.0.0.1 failed 0") != null);
    try testing.expect(log.ce_dur[0] > 0);
}

test "mutation 2026-12-03: query_end's duration runs from the send, and a statement run names its statement" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: FactLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok ++ parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try c.setTracer(log.tracer());
    const t0 = awakeNs(io);
    _ = try c.exec("SET a = 1", .{});
    const elapsed: u64 = @intCast(awakeNs(io) - t0);
    try testing.expect(log.qe_dur <= elapsed);
    // libpq's PQsendQueryPrepared names the statement too.
    try conn.libpq.sendQueryPrepared(c, "stmt1", .{});
    try testing.expect(std.mem.indexOf(u8, log.out.written(), "QS extended - stmt1\n") != null);
}

test "mutation 2026-12-03: a batch's statement run names its statement in the trace" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: FactLog = .{ .out = .init(testing.allocator) };
    defer log.out.deinit();
    var p: Pipe = .init(testing.allocator, trust_ok ++ prepared ++
        bound ++ rd_id_name ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++
        parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ ok_ready);
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    var st = try c.prepare("SELECT id, name FROM t WHERE id = $1", .{});
    defer st.deinit();
    try c.setTracer(log.tracer());
    var b = try c.batch(.{});
    defer b.deinit();
    try b.queryStatement(&st, .{ .values = &.{"1"} });
    var want: [64]u8 = undefined;
    const line = try std.fmt.bufPrint(&want, "QS extended - {s}\n", .{st.name()});
    try testing.expect(std.mem.indexOf(u8, log.out.written(), line) != null);
}

test "mutation 2026-12-03: configured SCRAM keys are handed to the exchange: no password is asked for" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00") ++
        msg('R', "\x00\x00\x00\x0br=other-nonce,s=c2FsdA==,i=4096"));
    defer p.deinit();
    var hosts = [_]conn.Config.Host{.{ .host = "127.0.0.1" }};
    var cfg: conn.Config = .{ .hosts = &hosts, .user = "u", .tls = .{ .mode = .disable }, .dial = p.dialer(), .scram_client_key = @splat(1), .scram_server_key = @splat(2) };
    var d: conn.Diagnostic = .{};
    // With both keys the exchange goes on to check the server's nonce; with one
    // missing the password would be asked for first.
    if (conn.connect(testing.allocator, io, &cfg, &d)) |c| {
        c.close();
        return error.TestUnexpectedResult;
    } else |e| try testing.expect(e != error.PasswordRequired);
}

const CaHook = struct {
    seen: bool = false,
    buf: [32]u8 = undefined,
    len: usize = 0,

    fn give(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: @import("oauth.zig").TokenRequest) std.mem.Allocator.Error!?[]u8 {
        const h: *CaHook = @ptrCast(@alignCast(ctx.?));
        h.seen = true;
        if (req.ca_file) |f| {
            @memcpy(h.buf[0..f.len], f);
            h.len = f.len;
        }
        return try gpa.dupe(u8, "tok-123");
    }
};

test "mutation 2026-12-03: oauth_ca_file reaches the token hook" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, sasl_oauth ++ saslContinue("{\"status\":\"invalid_token\"}") ++
        msg('E', "SFATAL\x00VFATAL\x00C28000\x00MOAuth bearer authentication failed\x00\x00"));
    defer p.deinit();
    var h: CaHook = .{};
    var parsed = try conninfo.parse(testing.allocator, "host=db user=u sslmode=disable hostaddr=192.0.2.1 oauth_issuer=https://issuer.example/.well-known/openid-configuration oauth_client_id=cid oauth_ca_file=/etc/ca.pem");
    defer parsed.deinit();
    var r = try config.resolve(testing.allocator, &parsed, .none, null);
    defer r.deinit();
    try testing.expectError(error.ServerError, tc.connect(testing.allocator, io, &r, .{ .dial = p.dialer(), .oauth_token = @as(@import("oauth.zig").TokenHook, .{ .ctx = &h, .token = CaHook.give }) }, null));
    try testing.expect(h.seen);
    try testing.expectEqualStrings("/etc/ca.pem", h.buf[0..h.len]);
}

test "mutation 2026-12-03: serverVersion is 0 once the connection broke, as PQserverVersion" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .init(testing.allocator, msg('R', "\x00\x00\x00\x00") ++
        msg('S', "server_version\x0019.0\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
        msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I"));
    defer p.deinit();
    const c = try pipeConn(io, &p);
    defer c.close();
    try testing.expectEqual(@as(i32, 190000), c.serverVersion());
    // The server has said everything it will: the answer never comes.
    if (c.exec("SELECT 1", .{})) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(conn.Conn.Status.bad, c.status());
    try testing.expectEqual(@as(i32, 0), c.serverVersion());
}
