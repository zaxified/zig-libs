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
        _ = read_buffer;
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.dials += 1;
        // Valid during the call only (it is the configuration's).
        p.last_host = if (target.host_name) |h| blk: {
            @memcpy(p.last_host_buf[0..h.len], h);
            break :blk p.last_host_buf[0..h.len];
        } else null;
        if (p.dials <= p.fail_first) return error.ConnectFailed;
        p.client = .{ .buffer = write_buffer, .vtable = &.{ .drain = drain } };
        return .{ .reader = &p.server, .writer = &p.client, .ctx = p, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: std.Io) void {
        _ = io;
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.closed += 1;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Pipe = @fieldParentPtr("client", w);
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

    fn password(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: conn.Config.CredentialsRequest) conn.Config.CredentialsError!?[]u8 {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.password_calls += 1;
        h.last_host_index = req.host_index;
        if (h.fail_credentials) return error.CredentialsUnavailable;
        return try gpa.dupe(u8, "s3cret");
    }

    fn after(ctx: ?*anyopaque, c: *conn.Conn) error{Rejected}!void {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.after_calls += 1;
        if (c.host_index < h.accept_from_host) return error.Rejected;
        _ = c.exec("SET search_path TO app", .{}) catch return error.Rejected;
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
