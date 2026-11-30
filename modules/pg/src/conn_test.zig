// SPDX-License-Identifier: MIT

//! `conn.connect` against scripted servers on loopback: the encryption
//! negotiation (SSLRequest answers, the injection check, the fallbacks), the
//! host and address order, and which failures move on and which stop. TLS
//! itself is exercised live against PostgreSQL and libpq
//! (`tools/interop.zig`).

const std = @import("std");
const testkit = @import("testkit");
const conn = @import("conn.zig");
const config = @import("config.zig");
const conninfo = @import("conninfo.zig");
const wire = @import("wire.zig");

const testing = std.testing;
const net = std.Io.net;

/// One backend message: tag, length, payload.
inline fn msg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

inline fn errorFields(comptime code: []const u8, comptime text: []const u8) []const u8 {
    return msg('E', "SFATAL\x00VFATAL\x00C" ++ code ++ "\x00M" ++ text ++ "\x00\x00");
}

/// A trust login: AuthenticationOk, one parameter, the key, ReadyForQuery.
const trust_ok = msg('R', "\x00\x00\x00\x00") ++ msg('S', "server_version\x0019.0\x00") ++
    msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");

const Step = union(enum) {
    ssl_request,
    startup,
    send: []const u8,
    /// One frontend message with this tag (its body is skipped).
    read: u8,
    /// Close the connection at once (the server went away).
    hangup,
    /// A CancelRequest; its pid and key are kept in `Seen`.
    cancel_request,
    /// Wait this many milliseconds.
    sleep: u32,
};

const Seen = struct {
    done: bool = false,
    ssl_requests: usize = 0,
    /// Read from the test thread while the server runs, hence atomic.
    reads: std.atomic.Value(usize) = .init(0),
    cancel_pid: i32 = 0,
    cancel_key: [256]u8 = undefined,
    cancel_key_len: usize = 0,
    user: [32]u8 = undefined,
    user_len: usize = 0,
};

const max_conns = 16;

/// A loopback server playing one script per accepted connection; a
/// connection beyond the scripts is counted and closed.
const Fake = struct {
    io: std.Io,
    listener: net.Server,
    scripts: []const []const Step,
    seen: [max_conns]Seen = @splat(.{}),
    accepted: usize = 0,
    unexpected: usize = 0,
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    unix_path: ?[]const u8 = null,

    fn start(f: *Fake, io: std.Io, scripts: []const []const Step) !void {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        f.* = .{ .io = io, .scripts = scripts, .listener = ip.listen(io, .{ .reuse_address = true }) catch |e|
            return testkit.loopbackSkip("listen failed ({t})", .{e}) };
        f.thread = try std.Thread.spawn(.{}, run, .{f});
    }

    /// Listens on a Unix socket at `path` instead.
    fn startUnix(f: *Fake, io: std.Io, path: []const u8, scripts: []const []const Step) !void {
        const ua = try net.UnixAddress.init(path);
        f.* = .{ .io = io, .scripts = scripts, .unix_path = path, .listener = ua.listen(io, .{}) catch |e|
            return testkit.skip("unix listen failed ({t})", .{e}) };
        f.thread = try std.Thread.spawn(.{}, run, .{f});
    }

    fn port(f: *const Fake) u16 {
        return f.listener.socket.address.getPort();
    }

    fn finish(f: *Fake) void {
        f.stop.store(true, .release);
        // Unblock accept.
        if (f.unix_path) |p| {
            if ((net.UnixAddress{ .path = p }).connect(f.io)) |s| s.close(f.io) else |_| {}
        } else if (net.IpAddress.parse("127.0.0.1", f.port())) |ip| {
            if (ip.connect(f.io, .{ .mode = .stream })) |s| s.close(f.io) else |_| {}
        } else |_| {}
        f.thread.?.join();
        f.listener.deinit(f.io);
    }

    fn run(f: *Fake) void {
        while (true) {
            const s = f.listener.accept(f.io) catch return;
            if (f.stop.load(.acquire)) {
                s.close(f.io);
                return;
            }
            const i = f.accepted;
            f.accepted += 1;
            if (i >= f.scripts.len or i >= max_conns) {
                f.unexpected += 1;
                s.close(f.io);
                continue;
            }
            f.play(s, f.scripts[i], &f.seen[i]) catch {};
            s.close(f.io);
        }
    }

    fn play(f: *Fake, s: net.Stream, script: []const Step, seen: *Seen) !void {
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var r = s.reader(f.io, &rbuf);
        var w = s.writer(f.io, &wbuf);
        for (script) |step| switch (step) {
            .ssl_request => {
                const got = try r.interface.takeArray(8);
                if (!std.mem.eql(u8, got, "\x00\x00\x00\x08\x04\xd2\x16\x2f")) return error.NotSslRequest;
                seen.ssl_requests += 1;
            },
            .startup => {
                const len = try r.interface.takeInt(u32, .big);
                if (len < 8 or len > 1000) return error.BadStartup;
                const body = try r.interface.take(len - 4);
                if (!std.mem.eql(u8, body[0..4], "\x00\x03\x00\x00")) return error.BadStartup;
                var it = std.mem.splitScalar(u8, body[4..], 0);
                while (it.next()) |name| {
                    if (name.len == 0) break;
                    const value = it.next() orelse return error.BadStartup;
                    if (std.mem.eql(u8, name, "user")) {
                        seen.user_len = @min(value.len, seen.user.len);
                        @memcpy(seen.user[0..seen.user_len], value[0..seen.user_len]);
                    }
                }
            },
            .send => |bytes| {
                try w.interface.writeAll(bytes);
                try w.interface.flush();
            },
            .hangup => {
                seen.done = true;
                return;
            },
            .sleep => |ms| try f.io.sleep(.fromMilliseconds(ms), .awake),
            .cancel_request => {
                const len = try r.interface.takeInt(u32, .big);
                if (len < 16 or len > 12 + 256) return error.BadCancel;
                if (try r.interface.takeInt(u32, .big) != 80877102) return error.BadCancel;
                seen.cancel_pid = try r.interface.takeInt(i32, .big);
                seen.cancel_key_len = len - 12;
                try r.interface.readSliceAll(seen.cancel_key[0..seen.cancel_key_len]);
            },
            .read => |tag| {
                const got = try r.interface.takeByte();
                if (got != tag) return error.UnexpectedMessage;
                const len = try r.interface.takeInt(u32, .big);
                try r.interface.discardAll(len - 4);
                _ = seen.reads.fetchAdd(1, .monotonic);
            },
        };
        seen.done = true;
        // Wait for the client to hang up (Terminate, or a plain close).
        _ = r.interface.discardRemaining() catch {};
    }
};

const Env = struct {
    sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} },

    fn resolve(e: *const Env, s: []const u8) !config.Resolved {
        var p = try conninfo.parse(testing.allocator, s);
        defer p.deinit();
        return config.resolve(testing.allocator, &p, e.sc.environment("tester"), null);
    }
};

fn connectTo(io: std.Io, info: []const u8, diag: *conn.Diagnostic) !*conn.Conn {
    return connectWith(io, info, diag, .{});
}

fn connectWith(io: std.Io, info: []const u8, diag: *conn.Diagnostic, options: conn.Options) !*conn.Conn {
    const env: Env = .{};
    var r = try env.resolve(info);
    defer r.deinit();
    var o = options;
    o.env = env.sc.environment("tester");
    return conn.connect(testing.allocator, io, &r, o, diag);
}

test "sslmode=disable: startup, parameters, key; Terminate on close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=alice", .{f.port()}), &d);
    try testing.expect(!c.sslInUse());
    try testing.expectEqualStrings("19.0", c.parameter("server_version").?);
    try testing.expectEqual(@as(?i32, 12345), c.backend_pid);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", c.cancelKey());
    try testing.expectEqual(@as(usize, 0), c.host_index);
    c.close();
    f.finish();
    try testing.expect(f.seen[0].done);
    try testing.expectEqual(@as(usize, 0), f.seen[0].ssl_requests);
    try testing.expectEqualStrings("alice", f.seen[0].user[0..f.seen[0].user_len]);
    try testing.expectEqual(@as(usize, 0), f.unexpected);
}

test "sslmode=prefer: N goes on in plaintext on the same connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .ssl_request, .{ .send = "N" }, .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=prefer", .{f.port()}), &d);
    try testing.expect(!c.sslInUse());
    c.close();
    f.finish();
    try testing.expect(f.seen[0].done);
    try testing.expectEqual(@as(usize, 1), f.seen[0].ssl_requests);
    try testing.expectEqual(@as(usize, 0), f.unexpected);
}

/// Connects with `info_fmt` (one `{d}`, the port) to one server playing
/// `scripts`; expects `want` and that every script ran.
fn expectRefused(scripts: []const []const Step, comptime info_fmt: []const u8, want: anyerror) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, scripts);
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, info_fmt, .{f.port()}), &d);
    if (got) |c| c.close() else |_| {}
    f.finish();
    try testing.expectError(want, got);
    for (scripts, 0..) |_, i| try testing.expect(f.seen[i].done);
    try testing.expectEqual(@as(usize, 0), f.unexpected);
}

test "SSLRequest answers: N under require, E unread, garbage, bytes behind S" {
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "N" } }}, "host=127.0.0.1 port={d} sslmode=require", error.SslNotSupported);
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "N" } }}, "host=127.0.0.1 port={d} sslmode=verify-full", error.SslNotSupported);
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "E" ++ errorFields("XX000", "fork failed") } }}, "host=127.0.0.1 port={d} sslmode=prefer", error.SslErrorResponse);
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "X" } }}, "host=127.0.0.1 port={d} sslmode=prefer", error.SslInvalidResponse);
    // A man in the middle's bytes behind the S (CVE-2021-23222).
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "S" ++ trust_ok } }}, "host=127.0.0.1 port={d} sslmode=require", error.UnencryptedDataAfterSslResponse);
}

test "sslmode=allow: plaintext refused, then a new connection asks for TLS" {
    try expectRefused(&.{
        &.{ .startup, .{ .send = errorFields("28000", "no pg_hba.conf entry") } },
        &.{ .ssl_request, .{ .send = "N" } },
    }, "host=127.0.0.1 port={d} sslmode=allow", error.SslNotSupported);
}

test "refusals that end the connect: an error after AuthenticationOk, a bad first message" {
    // Under allow an error before AuthenticationOk would reconnect with TLS;
    // after it, nothing more is tried.
    try expectRefused(&.{&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x00") ++ errorFields("53300", "too many connections") } }}, "host=127.0.0.1 port={d} sslmode=allow", error.ServerError);
    // A server that is not PostgreSQL.
    try expectRefused(&.{&.{ .startup, .{ .send = msg('Z', "I") } }}, "host=127.0.0.1 port={d} sslmode=disable", error.ProtocolViolation);
    // An oversized authentication request (libpq: at most 2000 bytes).
    try expectRefused(&.{&.{ .startup, .{ .send = "R\x00\x00\x07\xd1" } }}, "host=127.0.0.1 port={d} sslmode=disable", error.ProtocolViolation);
}

test "hosts: 57P03 moves to the next host; an authentication failure stops" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var buf: [192]u8 = undefined;
    {
        var a: Fake = undefined;
        try a.start(io, &.{&.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }});
        var b: Fake = undefined;
        try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ a.port(), b.port() }), &d);
        try testing.expectEqual(@as(usize, 1), c.host_index);
        c.close();
        a.finish();
        b.finish();
        try testing.expect(a.seen[0].done and b.seen[0].done);
    }
    {
        var a: Fake = undefined;
        try a.start(io, &.{&.{ .startup, .{ .send = errorFields("28P01", "password authentication failed") } }});
        var b: Fake = undefined;
        try b.start(io, &.{});
        var d: conn.Diagnostic = .{};
        const got = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ a.port(), b.port() }), &d);
        if (got) |c| c.close() else |_| {}
        a.finish();
        b.finish();
        try testing.expectError(error.ServerError, got);
        try testing.expectEqualStrings("28P01", &d.sqlstate.?);
        try testing.expectEqualStrings("password authentication failed", d.message());
        try testing.expectEqual(@as(?usize, 0), d.host_index);
        // The second host was never tried.
        try testing.expectEqual(@as(usize, 0), b.accepted);
    }
}

test "hosts: an unreachable address moves on" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A port that was free a moment ago: nothing listens there.
    const dead_port = blk: {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = ip.listen(io, .{ .reuse_address = true }) catch |e| return testkit.loopbackSkip("listen failed ({t})", .{e});
        defer l.deinit(io);
        break :blk l.socket.address.getPort();
    };
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ dead_port, b.port() }), &d);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    c.close();
    b.finish();
    // Nothing reachable at all.
    var d2: conn.Diagnostic = .{};
    try testing.expectError(error.ConnectionFailed, connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{dead_port}), &d2));
}

test "options refused before connecting" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.GssEncryptionRequired, connectTo(io, "host=127.0.0.1 gssencmode=require", &d));
    try testing.expectError(error.InvalidConnectTimeout, connectTo(io, "host=127.0.0.1 connect_timeout=soon", &d));
}

test "a Unix socket is plaintext whatever sslmode says; the path is <dir>/.s.PGSQL.<port>" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Short and private: sun_path holds 108 bytes.
    var dir_buf: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    const dir = try std.fmt.bufPrint(&dir_buf, "/tmp/pgconn-{x}", .{rnd});
    std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |e| return testkit.skip("cannot create {s} ({t})", .{ dir, e });
    defer std.Io.Dir.deleteDirAbsolute(io, dir) catch {};
    var path_buf: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/.s.PGSQL.6432", .{dir});
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    var f: Fake = undefined;
    try f.startUnix(io, path, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 sslmode=verify-full", .{dir}), &d);
    if (got) |c| {
        try testing.expect(!c.sslInUse());
        c.close();
    } else |_| {}
    f.finish();
    _ = try got;
    try testing.expect(f.seen[0].done);
    try testing.expectEqual(@as(usize, 0), f.seen[0].ssl_requests);
}

test "hosts: tried in the configured order without load_balance_hosts=random" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const rounds = 12;
    const one: []const Step = &.{ .startup, .{ .send = trust_ok } };
    const scripts: [rounds][]const Step = @splat(one);
    var a: Fake = undefined;
    try a.start(io, &scripts);
    var b: Fake = undefined;
    try b.start(io, &.{});
    var buf: [192]u8 = undefined;
    for (0..rounds) |_| {
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ a.port(), b.port() }), &d);
        const first = c.host_index;
        c.close();
        // A shuffled order would reach the second host about half the time.
        try testing.expectEqual(@as(usize, 0), first);
    }
    a.finish();
    b.finish();
    try testing.expectEqual(@as(usize, 0), b.accepted);
}

test "sslcertmode=require: AuthenticationOk without a certificate request ends the connect" {
    try expectRefused(&.{&.{ .startup, .{ .send = trust_ok } }}, "host=127.0.0.1 port={d} sslmode=disable sslcertmode=require", error.ServerDidNotRequestCertificate);
    // allow (the default) and disable go on.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_][]const u8{ "allow", "disable" }) |mode| {
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable sslcertmode={s}", .{ f.port(), mode }), &d);
        c.close();
        f.finish();
    }
}

test "no password: libpq sends no empty one, it reports none was supplied" {
    // AuthenticationCleartextPassword; the client must hang up without a 'p'.
    try expectRefused(&.{&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x03") } }}, "host=127.0.0.1 port={d} sslmode=disable", error.PasswordRequired);
    try expectRefused(&.{&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x03") } }}, "host=127.0.0.1 port={d} sslmode=disable password=", error.PasswordRequired);
}

// ── queries ──────────────────────────────────────────────────────────────────

const rd_one_int = "\x00\x01" ++ "n\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
const one_row = msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x00\x0242") ++ msg('C', "SELECT 1\x00");

/// A connection to a server playing `after` once startup is done.
fn withQueries(io: std.Io, f: *Fake, after: []const Step, options: conn.Options) !*conn.Conn {
    var steps: [32]Step = undefined;
    steps[0] = .startup;
    steps[1] = .{ .send = trust_ok };
    @memcpy(steps[2..][0..after.len], after);
    const scripts = try testing.allocator.alloc([]const Step, 1);
    scripts[0] = try testing.allocator.dupe(Step, steps[0 .. 2 + after.len]);
    try f.start(io, scripts);
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    return connectWith(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}), &d, options);
}

fn finishQueries(f: *Fake) void {
    f.finish();
    testing.allocator.free(f.scripts[0]);
    testing.allocator.free(f.scripts);
}

const Notices = struct {
    count: usize = 0,
    last_code: [5]u8 = @splat(' '),
    last_text: [64]u8 = undefined,
    last_text_len: usize = 0,
    fn handle(ctx: ?*anyopaque, n: *const @import("query.zig").Result) void {
        const self: *Notices = @ptrCast(@alignCast(ctx.?));
        self.count += 1;
        if (n.errorField('C')) |c| @memcpy(&self.last_code, c[0..5]);
        self.last_text_len = @min(n.error_message.len, self.last_text.len);
        @memcpy(self.last_text[0..self.last_text_len], n.error_message[0..self.last_text_len]);
    }
    fn text(self: *const Notices) []const u8 {
        return self.last_text[0..self.last_text_len];
    }
};

test "exec: rows, notices to the hook, NOTIFY queued, ParameterStatus kept, an error is a result" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var notices: Notices = .{};
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('N', "SWARNING\x00C01000\x00Mcareful\x00\x00") ++ msg('A', "\x00\x00\x30\x39ch\x00hello\x00") ++
            msg('S', "application_name\x00x\x00") ++ one_row ++ msg('Z', "T") },
        .{ .read = 'Q' },
        .{ .send = msg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ msg('Z', "E") },
    }, .{ .notice_handler = .{ .ctx = &notices, .handle = Notices.handle } });
    {
        var r = try c.exec("SELECT 42");
        defer r.deinit();
        try testing.expectEqualStrings("42", r.value(0, 0).?);
        try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    }
    try testing.expectEqual(@as(usize, 1), notices.count);
    try testing.expectEqualStrings("01000", &notices.last_code);
    try testing.expectEqualStrings("WARNING:  careful\n", notices.text());
    try testing.expectEqualStrings("x", c.parameter("application_name").?);
    var n = (try c.nextNotification()).?;
    try testing.expectEqualStrings("ch", n.channel);
    try testing.expectEqualStrings("hello", n.payload);
    try testing.expectEqual(@as(i32, 12345), n.pid);
    n.deinit(testing.allocator);
    try testing.expect((try c.nextNotification()) == null);
    {
        var r = try c.exec("SELECT 1/0");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expectEqualStrings("22012", r.errorField('C').?);
        try testing.expect(!c.broken);
    }
    c.close();
    finishQueries(&f);
}

test "exec: a FATAL error and the server gone give libpq's field-less error; the connection is broken" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('E', "SFATAL\x00C57P01\x00Mterminating\x00\x00") },
        .hangup,
    }, .{});
    // The fake server closes after its script.
    {
        var r = try c.exec("SELECT pg_terminate_backend(pg_backend_pid())");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
    }
    try testing.expect(c.broken);
    try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1"));
    c.close();
    finishQueries(&f);
}

test "execParams sends Parse, Bind, Describe, Execute, Sync; prepare Parse, Sync" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'P' },                                                      .{ .read = 'B' }, .{ .read = 'D' }, .{ .read = 'E' },                           .{ .read = 'S' },
        .{ .send = msg('1', "") ++ msg('2', "") ++ one_row ++ msg('Z', "I") }, .{ .read = 'P' }, .{ .read = 'S' }, .{ .send = msg('1', "") ++ msg('Z', "I") },
    }, .{});
    {
        var r = try c.execParams("SELECT $1::int", .{ .types = &.{23}, .values = &.{"42"} });
        defer r.deinit();
        try testing.expectEqualStrings("42", r.value(0, 0).?);
    }
    {
        var r = try c.prepare("s", "SELECT 1", &.{});
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.command_ok, r.status);
    }
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 7), f.seen[0].reads.load(.monotonic));
}

test "refusals before anything is sent leave the connection usable" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('Z', "I") },
    }, .{});
    try testing.expectError(error.EmbeddedNul, c.exec("SELECT \x00"));
    try testing.expectError(error.EmbeddedNul, c.execParams("SELECT 1", .{ .types = &.{}, .values = &.{"a"}, .formats = &.{ .text, .text } }) catch |e| switch (e) {
        error.InvalidArgument => error.EmbeddedNul,
        else => e,
    });
    try testing.expectError(error.InvalidArgument, c.execPrepared("s", .{ .types = &.{23} }));
    try testing.expectError(error.EmbeddedNul, c.prepare("s\x00", "SELECT 1", &.{}));
    // Only the next query reaches the server.
    var r = try c.exec("SELECT 42");
    r.deinit();
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 1), f.seen[0].reads.load(.monotonic));
}

test "a value larger than the read buffer; the message limit; COPY pauses the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const big_len = 200_000;
    const big_row = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, 4 + 2 + 4 + big_len, .big);
        var vlen: [4]u8 = undefined;
        std.mem.writeInt(u32, &vlen, big_len, .big);
        break :blk "D" ++ len ++ "\x00\x01" ++ vlen;
    };
    const big_value: [big_len]u8 = @splat('x');
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ big_row },
            .{ .send = &big_value },
            .{ .send = msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
            .{ .read = 'Q' },
            .{ .send = msg('H', "\x00\x00\x01\x00\x00") },
        }, .{});
        var r = try c.exec("SELECT repeat('x', 200000)");
        try testing.expectEqual(@as(usize, big_len), r.value(0, 0).?.len);
        r.deinit();
        var copy = try c.exec("COPY (SELECT 1) TO STDOUT");
        try testing.expectEqual(@import("query.zig").Status.copy_out, copy.status);
        try testing.expectEqual(@as(usize, 1), copy.nfields());
        copy.deinit();
        try testing.expectError(error.CopyInProgress, c.exec("SELECT 1"));
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ big_row },
        }, .{ .max_message_len = 1000 });
        try testing.expectError(error.MessageTooLarge, c.exec("SELECT repeat('x', 200000)"));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
}

test "a reply out of protocol breaks the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('D', "\x00\x01\x00\x00\x00\x011") },
    }, .{});
    try testing.expectError(error.ProtocolViolation, c.exec("SELECT 1"));
    try testing.expect(c.broken);
    c.close();
    finishQueries(&f);
}

// ── target_session_attrs ─────────────────────────────────────────────────────

inline fn serverOk(comptime hot_standby: ?[]const u8, comptime read_only: ?[]const u8) []const u8 {
    comptime {
        var out: []const u8 = msg('R', "\x00\x00\x00\x00");
        if (hot_standby) |v| out = out ++ msg('S', "in_hot_standby\x00" ++ v ++ "\x00");
        if (read_only) |v| out = out ++ msg('S', "default_transaction_read_only\x00" ++ v ++ "\x00");
        return out ++ msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
    }
}

const standby_ok = serverOk("on", "off");
const primary_ok = serverOk("off", "off");
const readonly_ok = serverOk("off", "on");
/// A server too old to report the two, answering the check query.
const silent_ok = serverOk(null, null);

/// Connects to a standby (A) and a primary (B) with `attrs`; returns which
/// host answered, or the error. A rejected server gets Terminate.
fn twoServers(io: std.Io, a_script: []const []const Step, b_script: []const []const Step, comptime attrs: []const u8) !struct { anyerror!usize, Fake, Fake } {
    var a: Fake = undefined;
    try a.start(io, a_script);
    var b: Fake = undefined;
    try b.start(io, b_script);
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable target_session_attrs=" ++ attrs, .{ a.port(), b.port() }), &d);
    var which: anyerror!usize = undefined;
    if (got) |c| {
        which = c.host_index;
        c.close();
    } else |e| which = e;
    a.finish();
    b.finish();
    return .{ which, a, b };
}

test "target_session_attrs from ParameterStatus: the wrong server is closed politely, the next host taken" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const rejected: []const Step = &.{ .startup, .{ .send = standby_ok }, .{ .read = 'X' } };
    const standby: []const Step = &.{ .startup, .{ .send = standby_ok } };
    const primary: []const Step = &.{ .startup, .{ .send = primary_ok } };
    {
        const which, const a, _ = try twoServers(io, &.{rejected}, &.{primary}, "primary");
        try testing.expectEqual(@as(usize, 1), try which);
        try testing.expectEqual(@as(usize, 1), a.seen[0].reads.load(.monotonic)); // the Terminate
    }
    {
        const which, _, const b = try twoServers(io, &.{standby}, &.{}, "standby");
        try testing.expectEqual(@as(usize, 0), try which);
        try testing.expectEqual(@as(usize, 0), b.accepted);
    }
    {
        const which, _, _ = try twoServers(io, &.{rejected}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        const which, _, _ = try twoServers(io, &.{standby}, &.{}, "read-only");
        try testing.expectEqual(@as(usize, 0), try which);
    }
    {
        // Two primaries and standby: no host fits.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = primary_ok }, .{ .read = 'X' } }}, &.{&.{ .startup, .{ .send = primary_ok }, .{ .read = 'X' } }}, "standby");
        try testing.expectError(error.TargetSessionAttrsNotMet, which);
    }
    {
        // prefer-standby: no standby on the first pass, the first host on the second.
        const which, const a, _ = try twoServers(io, &.{
            &.{ .startup, .{ .send = primary_ok }, .{ .read = 'X' } },
            &.{ .startup, .{ .send = primary_ok } },
        }, &.{&.{ .startup, .{ .send = primary_ok }, .{ .read = 'X' } }}, "prefer-standby");
        try testing.expectEqual(@as(usize, 0), try which);
        try testing.expectEqual(@as(usize, 2), a.accepted);
    }
    {
        // default_transaction_read_only alone makes a session read-only.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = readonly_ok }, .{ .read = 'X' } }}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
}

const rd_text = "\x00\x01" ++ "transaction_read_only\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";

test "target_session_attrs without the parameters: SHOW transaction_read_only, pg_is_in_recovery(); a failed check moves on" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const answer_on = msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x02on") ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
    const answer_t = msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x01t") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I");
    {
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = answer_on } }}, &.{}, "read-only");
        try testing.expectEqual(@as(usize, 0), try which);
    }
    {
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = answer_t }, .{ .read = 'X' } }}, &.{&.{ .startup, .{ .send = primary_ok } }}, "primary");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        // The check query fails: that server is rejected.
        const err = msg('E', "SERROR\x00C42883\x00Mno such function\x00\x00") ++ msg('Z', "I");
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = err }, .{ .read = 'X' } }}, &.{&.{ .startup, .{ .send = standby_ok } }}, "standby");
        try testing.expectEqual(@as(usize, 1), try which);
    }
}

test "connect_timeout: a silent server times out and the next host is taken" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A reads the startup packet and never answers.
    var a: Fake = undefined;
    try a.start(io, &.{&.{.startup}});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const started = std.Io.Clock.awake.now(io);
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable connect_timeout=1", .{ a.port(), b.port() }), &d);
    const took = started.durationTo(std.Io.Clock.awake.now(io));
    try testing.expectEqual(@as(usize, 1), c.host_index);
    c.close();
    a.finish();
    b.finish();
    try testing.expect(took.toMilliseconds() >= 900);
    try testing.expect(took.toMilliseconds() < 5000);
    // Without another host, the timeout is the connect's failure.
    var s: Fake = undefined;
    try s.start(io, &.{&.{.startup}});
    try testing.expectError(error.ConnectionFailed, connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable connect_timeout=1", .{s.port()}), &d));
    s.finish();
}

// ── cancel ───────────────────────────────────────────────────────────────────

test "cancel: a new connection to the same address sends the key; the close is the answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The first connection, then the cancel connection on the same server.
    var f: Fake = undefined;
    try f.start(io, &.{
        &.{ .startup, .{ .send = trust_ok } },
        &.{ .cancel_request, .hangup },
        &.{ .cancel_request, .{ .send = "?" }, .hangup },
    });
    const env: Env = .{};
    var buf: [128]u8 = undefined;
    var r = try env.resolve(try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}));
    defer r.deinit();
    var d: conn.Diagnostic = .{};
    const options: conn.Options = .{ .env = env.sc.environment("tester") };
    const c = try conn.connect(testing.allocator, io, &r, options, &d);
    const token = c.cancelToken().?;
    // The token is a value: it outlives the connection (and the scripted
    // server serves one connection at a time).
    c.close();
    try conn.cancel(testing.allocator, io, &r, options, &token, &d);
    // A server that answers with a byte instead of closing.
    try testing.expectError(error.UnexpectedCancelResponse, conn.cancel(testing.allocator, io, &r, options, &token, &d));
    f.finish();
    try testing.expectEqual(@as(i32, 12345), f.seen[1].cancel_pid);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", f.seen[1].cancel_key[0..f.seen[1].cancel_key_len]);
    try testing.expectEqual(@as(usize, 0), f.unexpected);
    // A token for a host this configuration does not have.
    var bad = token;
    bad.host_index = 5;
    try testing.expectError(error.InvalidCancelToken, conn.cancel(testing.allocator, io, &r, options, &bad, &d));
    // Nobody listens at the token's address any more.
    try testing.expectError(error.ConnectionFailed, conn.cancel(testing.allocator, io, &r, options, &token, &d));
}

test "connect_timeout=0 and negative mean no bound" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_][]const u8{ "0", "-5" }) |t| {
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable connect_timeout={s}", .{ f.port(), t }), &d);
        c.close();
        f.finish();
    }
}

const Status = @import("query.zig").Status;

fn expectNext(c: *conn.Conn, status: Status) !void {
    var r = (try c.getResult()) orelse return error.TestUnexpectedResult;
    defer r.deinit();
    try testing.expectEqual(status, r.status);
}

test "sendQuery and getResult: a result per statement, then null; one command at a time; exec drops what is not taken" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('C', "SET\x00") ++ msg('Z', "I") },
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('Z', "I") },
        .{ .read = 'Q' },
        .{ .send = msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x00\x017") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
    }, .{});
    try testing.expect((try c.getResult()) == null);
    try c.sendQuery("SELECT 42; SET x = 1");
    try testing.expectError(error.CommandInProgress, c.sendQuery("SELECT 2"));
    try testing.expectError(error.CommandInProgress, c.enterPipelineMode());
    try testing.expectEqual(conn.TransactionStatus.active, c.transactionStatus());
    try expectNext(c, .tuples_ok);
    try expectNext(c, .command_ok);
    try testing.expect((try c.getResult()) == null);
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    try testing.expect((try c.getResult()) == null);
    // Sent and not taken: the next exec drops it.
    try c.sendQuery("SELECT 42");
    var r = try c.exec("SELECT 7");
    defer r.deinit();
    try testing.expectEqualStrings("7", r.value(0, 0).?);
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 3), f.seen[0].reads.load(.monotonic));
}

test "pipeline: no Sync per command, nothing sent before the sync point, aborted up to it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'P' }, .{ .read = 'B' },                           .{ .read = 'D' },                                                                                                                                                   .{ .read = 'E' },
        .{ .read = 'P' }, .{ .read = 'B' },                           .{ .read = 'D' },                                                                                                                                                   .{ .read = 'E' },
        .{ .read = 'P' }, .{ .read = 'S' },                           .{ .send = msg('1', "") ++ msg('2', "") ++ one_row ++ msg('1', "") ++ msg('2', "") ++ msg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ msg('Z', "I") }, .{ .read = 'P' },
        .{ .read = 'S' }, .{ .send = msg('1', "") ++ msg('Z', "I") },
    }, .{});
    try c.enterPipelineMode();
    try testing.expectEqual(@import("query.zig").PipelineStatus.on, c.pipelineStatus());
    try c.sendQueryParams("SELECT 42", .{});
    try c.sendQueryParams("SELECT 1/0", .{});
    try c.sendPrepare("p", "SELECT 3", &.{});
    try testing.expectError(error.NotAllowedInPipelineMode, c.sendQuery("SELECT 1"));
    try testing.expectError(error.NotAllowedInPipelineMode, c.exec("SELECT 1"));
    try testing.expectError(error.CommandInProgress, c.exitPipelineMode());
    try c.pipelineSync();
    try expectNext(c, .tuples_ok);
    try testing.expect((try c.getResult()) == null);
    try expectNext(c, .fatal_error);
    try testing.expectEqual(@import("query.zig").PipelineStatus.aborted, c.pipelineStatus());
    try testing.expect((try c.getResult()) == null);
    try expectNext(c, .pipeline_aborted);
    try testing.expect((try c.getResult()) == null);
    try expectNext(c, .pipeline_sync);
    try testing.expectEqual(@import("query.zig").PipelineStatus.on, c.pipelineStatus());
    try testing.expect((try c.getResult()) == null);
    // Buffered until sent: sendPipelineSync, then flush.
    try c.sendPrepare("q", "SELECT 4", &.{});
    try c.sendPipelineSync();
    try c.flush();
    try expectNext(c, .command_ok);
    try testing.expect((try c.getResult()) == null);
    try expectNext(c, .pipeline_sync);
    try c.exitPipelineMode();
    try testing.expectError(error.NotInPipelineMode, c.pipelineSync());
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 12), f.seen[0].reads.load(.monotonic));
}

test "waitNotification: one that comes later, none in time, then the server gone" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .sleep = 100 },
        .{ .send = msg('A', "\x00\x00\x30\x39ch\x00later\x00") },
        .{ .sleep = 400 },
        .hangup,
    }, .{});
    var n = (try c.waitNotification(.fromSeconds(5))).?;
    try testing.expectEqualStrings("later", n.payload);
    n.deinit(testing.allocator);
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expect((try c.waitNotification(.fromMilliseconds(50))) == null);
    const took = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try testing.expect(took >= 40 and took < 350);
    try testing.expectError(error.ConnectionLost, c.waitNotification(null));
    try testing.expectEqual(conn.TransactionStatus.unknown, c.transactionStatus());
    c.close();
    finishQueries(&f);
}

test "isBusy and consumeInput: busy until the reply is in, then getResult does not wait" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .sleep = 300 },
        .{ .send = one_row ++ msg('Z', "I") },
    }, .{});
    try testing.expect(!(try c.isBusy()));
    try c.sendQuery("SELECT 42");
    try testing.expect(try c.isBusy());
    try c.consumeInput(.fromMilliseconds(20));
    try testing.expect(try c.isBusy());
    while (try c.isBusy()) try c.consumeInput(null);
    try expectNext(c, .tuples_ok);
    try testing.expect(!(try c.isBusy()));
    try testing.expect((try c.getResult()) == null);
    c.close();
    finishQueries(&f);
}

test "a connection lost under a command: its error result once, then null; sends refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .hangup,
    }, .{});
    try c.sendQuery("SELECT 1");
    {
        var r = (try c.getResult()).?;
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
    }
    try testing.expect((try c.getResult()) == null);
    try testing.expectError(error.ConnectionBroken, c.sendQuery("SELECT 1"));
    try testing.expectError(error.ConnectionBroken, c.enterPipelineMode());
    try testing.expectEqual(conn.TransactionStatus.unknown, c.transactionStatus());
    c.close();
    finishQueries(&f);
}

/// Waits up to 2 s for the server to have read `n` messages.
fn expectReads(f: *Fake, n: usize) !void {
    for (0..200) |_| {
        if (f.seen[0].reads.load(.monotonic) >= n) return;
        try f.io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.TestExpectedReads;
}

test "a request goes out when sent, and so does a flush request outside pipeline mode" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'H' },
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('Z', "I") },
    }, .{});
    try c.sendFlushRequest();
    try expectReads(&f, 1);
    try c.sendQuery("SELECT 42");
    // Nothing waited on the reply: the query went out with the send.
    try expectReads(&f, 2);
    try testing.expectError(error.CommandInProgress, c.sendFlushRequest());
    try expectNext(c, .tuples_ok);
    try testing.expect((try c.getResult()) == null);
    c.close();
    finishQueries(&f);
}

test "the extended synchronous calls are refused in pipeline mode before anything is sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{}, .{});
    try c.enterPipelineMode();
    try testing.expectError(error.NotAllowedInPipelineMode, c.execParams("SELECT 1", .{}));
    try testing.expectError(error.NotAllowedInPipelineMode, c.prepare("s", "SELECT 1", &.{}));
    try testing.expectError(error.NotAllowedInPipelineMode, c.execPrepared("s", .{}));
    try testing.expectError(error.NotAllowedInPipelineMode, c.describePrepared("s"));
    try testing.expectError(error.NotAllowedInPipelineMode, c.closePortal("p"));
    try testing.expectEqual(@as(usize, 0), c.m.queued());
    try c.exitPipelineMode();
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 0), f.seen[0].reads.load(.monotonic));
}

test "read-ahead: a notice behind a finished result, ReadyForQuery taken by nextNotification" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var notices: Notices = .{};
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('N', "SNOTICE\x00C00000\x00Mbehind\x00\x00") ++ msg('Z', "T") },
    }, .{ .notice_handler = .{ .ctx = &notices, .handle = Notices.handle } });
    try c.sendQuery("SELECT 42");
    try expectNext(c, .tuples_ok);
    // The notice came behind the result and is taken at once (pqParseInput3
    // takes notices in any state); the ReadyForQuery waits.
    try testing.expectEqual(@as(usize, 1), notices.count);
    try testing.expectEqual(conn.TransactionStatus.active, c.transactionStatus());
    try testing.expect((try c.nextNotification()) == null);
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    try testing.expect((try c.getResult()) == null);
    c.close();
    finishQueries(&f);
}

test "idle: an ErrorResponse goes to the notice handler" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var notices: Notices = .{};
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .send = msg('E', "SFATAL\x00C57P01\x00Mterminating connection due to administrator command\x00\x00") },
        .hangup,
    }, .{ .notice_handler = .{ .ctx = &notices, .handle = Notices.handle } });
    try testing.expectError(error.ConnectionLost, c.waitNotification(null));
    try testing.expectEqual(@as(usize, 1), notices.count);
    try testing.expectEqualStrings("57P01", &notices.last_code);
    c.close();
    finishQueries(&f);
}

const d_row = msg('D', "\x00\x01\x00\x00\x00\x0242");

test "isBusy does not wait on a message that has only partly arrived" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('T', rd_one_int) ++ d_row[0..6] },
        .{ .sleep = 400 },
        .{ .send = d_row[6..] ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
    }, .{});
    try c.sendQuery("SELECT 42");
    try c.consumeInput(.fromMilliseconds(150));
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expect(try c.isBusy());
    try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 150);
    while (try c.isBusy()) try c.consumeInput(null);
    var r = (try c.getResult()).?;
    defer r.deinit();
    try testing.expectEqualStrings("42", r.value(0, 0).?);
    try testing.expect((try c.getResult()) == null);
    c.close();
    finishQueries(&f);
}

const syntax_error = msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error at or near \"FRM\"\x00P10\x00\x00");

test "error texts: the cursor from the query sent, the connection's text, the verbosity, no query for a prepared execution" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },                           .{ .send = syntax_error ++ msg('Z', "I") },
        .{ .read = 'Q' },                           .{ .send = one_row ++ msg('Z', "I") },
        .{ .read = 'Q' },                           .{ .send = syntax_error ++ msg('Z', "I") },
        .{ .read = 'B' },                           .{ .read = 'D' },
        .{ .read = 'E' },                           .{ .read = 'S' },
        .{ .send = syntax_error ++ msg('Z', "I") },
    }, .{});
    const at_frm = "ERROR:  syntax error at or near \"FRM\"\nLINE 1: SELECT 1 FRM t\n                 ^\n";
    {
        var r = try c.exec("SELECT 1 FRM t");
        defer r.deinit();
        try testing.expectEqualStrings(at_frm, r.error_message);
        try testing.expectEqualStrings(at_frm, c.errorMessage());
        const v = try r.verboseErrorMessage(testing.allocator, .verbose, .always);
        defer testing.allocator.free(v);
        try testing.expectEqualStrings("ERROR:  42601: syntax error at or near \"FRM\"\nLINE 1: SELECT 1 FRM t\n                 ^\n", v);
        const q = try r.verboseErrorMessage(testing.allocator, .sqlstate, .never);
        defer testing.allocator.free(q);
        try testing.expectEqualStrings("ERROR:  42601\n", q);
    }
    {
        var r = try c.exec("SELECT 42");
        defer r.deinit();
        // A new command cycle clears the connection's text.
        try testing.expectEqualStrings("", c.errorMessage());
        try testing.expectEqualStrings("", r.error_message);
        try testing.expectError(error.NotAnErrorResult, r.verboseErrorMessage(testing.allocator, .default, .errors));
    }
    try testing.expectEqual(@import("message.zig").Verbosity.default, c.setErrorVerbosity(.terse));
    {
        var r = try c.exec("SELECT 1 FRM t");
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  syntax error at or near \"FRM\" at character 10\n", r.error_message);
    }
    _ = c.setErrorVerbosity(.default);
    {
        // libpq keeps no query text for a prepared statement's execution.
        var r = try c.execPrepared("s", .{});
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  syntax error at or near \"FRM\" at character 10\n", r.error_message);
    }
    c.close();
    finishQueries(&f);
}

test "error texts follow the client_encoding the server reports" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('S', "client_encoding\x00LATIN1\x00") ++ msg('C', "SET\x00") ++ msg('Z', "I") },
        .{ .read = 'Q' },
        .{ .send = msg('E', "SERROR\x00Mbad\x00P3\x00\x00") ++ msg('Z', "I") },
    }, .{});
    var set = try c.exec("SET client_encoding = 'LATIN1'");
    set.deinit();
    // By byte: character 3 is the line break, so the cursor stays on line 1.
    var r = try c.exec("\xc3\xa9\nx");
    defer r.deinit();
    try testing.expectEqualStrings("ERROR:  bad\nLINE 1: \xc3\xa9\n          ^\n", r.error_message);
    c.close();
    finishQueries(&f);
}

test "a lost connection's result has a text of its own, after the server's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('E', "SFATAL\x00C57P01\x00Mterminating\x00\x00") },
        .hangup,
    }, .{});
    var r = try c.exec("SELECT 1");
    defer r.deinit();
    try testing.expectEqualStrings("FATAL:  terminating\nconnection to the server lost\n", r.error_message);
    const v = try r.verboseErrorMessage(testing.allocator, .verbose, .always);
    defer testing.allocator.free(v);
    try testing.expectEqualStrings(r.error_message, v);
    c.close();
    finishQueries(&f);
}

test "limits a server cannot push past: pending NOTIFYs, distinct parameters" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('A', "\x00\x00\x00\x01ch\x001\x00") ++ msg('A', "\x00\x00\x00\x01ch\x002\x00") ++ msg('A', "\x00\x00\x00\x01ch\x003\x00") ++ one_row ++ msg('Z', "I") },
        }, .{ .max_pending_notifications = 2 });
        var r = try c.exec("SELECT 1");
        r.deinit();
        try testing.expectEqual(@as(u64, 1), c.notifications_dropped);
        var n = (try c.nextNotification()).?;
        try testing.expectEqualStrings("2", n.payload);
        n.deinit(testing.allocator);
        c.close();
        finishQueries(&f);
    }
    {
        // 257 distinct ParameterStatus names: the 257th breaks the connection.
        var many: std.ArrayList(u8) = .empty;
        defer many.deinit(testing.allocator);
        for (0..257) |i| {
            var body: [16]u8 = undefined;
            const b = try std.fmt.bufPrint(&body, "p{d}\x00v\x00", .{i});
            try many.append(testing.allocator, 'S');
            var len: [4]u8 = undefined;
            std.mem.writeInt(u32, &len, @intCast(b.len + 4), .big);
            try many.appendSlice(testing.allocator, &len);
            try many.appendSlice(testing.allocator, b);
        }
        try many.appendSlice(testing.allocator, one_row ++ msg('Z', "I"));
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = many.items },
        }, .{});
        try testing.expectError(error.ProtocolViolation, c.exec("SELECT 1"));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
}

test "caller mistakes: a value out of range, a Bind over the protocol's size, a hand-made cancel token" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('Z', "I") },
    }, .{});
    // Values that sum past 2 GiB: refused before the Parse is buffered (the
    // lengths are only read, never the bytes).
    var small: [1]u8 = .{0};
    const huge = @as([*]const u8, &small)[0 .. 1 << 30];
    try testing.expectError(error.TooLarge, c.execParams("SELECT $1, $2, $3", .{ .values = &.{ huge, huge, huge } }));
    // The connection is clean: the next query goes alone.
    var r = try c.exec("SELECT 42");
    defer r.deinit();
    try testing.expectEqualStrings("42", r.value(0, 0).?);
    try testing.expect(r.value(1, 0) == null);
    try testing.expect(r.value(0, 7) == null);
    try testing.expect(r.isNull(5, 5));
    var token = c.cancelToken().?;
    token.key_len = 10_000;
    const env: Env = .{};
    var res = try env.resolve("host=127.0.0.1 port=1 sslmode=disable");
    defer res.deinit();
    try testing.expectError(error.InvalidCancelToken, conn.cancel(testing.allocator, io, &res, .{}, &token, null));
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 1), f.seen[0].reads.load(.monotonic));
}

// ── mutation run 2026-11-30, batch B: queries and replies (part X) ──

// ── mutation run 2026-11-30, batch B: connecting, TLS, cancel (part Y) ──
