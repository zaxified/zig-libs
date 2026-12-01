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
        var res = try c.simpleQuery("SELECT 1 FRM t");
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
        var b = try c.batch();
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
