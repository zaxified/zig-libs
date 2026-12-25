// SPDX-License-Identifier: MIT

//! `conn.connect` against scripted servers on loopback: the encryption
//! negotiation (SSLRequest answers, the injection check, the fallbacks), the
//! host and address order, and which failures move on and which stop. TLS
//! itself is exercised live against PostgreSQL and libpq
//! (`tools/interop.zig`).

const std = @import("std");
const testkit = @import("testkit");
const netaddr = @import("netaddr");
const conn = @import("conn.zig");
const tc = @import("test_config.zig");
const config = @import("config.zig");
const conninfo = @import("conninfo.zig");
const wire = @import("wire.zig");
const scram = @import("scram.zig");
const gss = @import("gss.zig");
const Config = @import("Config.zig");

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

fn connectWith(io: std.Io, info: []const u8, diag: *conn.Diagnostic, options: anytype) !*conn.Conn {
    const env: Env = .{};
    var r = try env.resolve(info);
    defer r.deinit();
    var cfg = try tc.of(testing.allocator, &r, options);
    defer cfg.deinit();
    cfg.env = env.sc.environment("tester");
    return conn.connect(testing.allocator, io, &cfg, diag);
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

test "a TCP connection has Nagle off (TCP_NODELAY), as libpq sets it" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=alice", .{f.port()}), &d);
    var on: c_int = 0;
    var len: std.posix.socklen_t = @sizeOf(c_int);
    const rc = std.os.linux.getsockopt(c.sock.stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, @ptrCast(&on), &len);
    c.close();
    f.finish();
    try testing.expectEqual(@as(usize, 0), rc);
    try testing.expectEqual(@as(c_int, 1), on);
}

fn sockOpt(c: *const conn.Conn, level: i32, name: u32) !c_int {
    var v: c_int = 0;
    var len: std.posix.socklen_t = @sizeOf(c_int);
    const rc = std.os.linux.getsockopt(c.sock.stream.socket.handle, level, name, @ptrCast(&v), &len);
    if (rc != 0) return error.GetSockOptFailed;
    return v;
}

test "keepalives: on by default; the options given go on the TCP socket; 0 turns them off" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{ &.{ .startup, .{ .send = trust_ok } }, &.{ .startup, .{ .send = trust_ok } }, &.{ .startup, .{ .send = trust_ok } } });
    defer f.finish();
    var buf: [256]u8 = undefined;
    var d: conn.Diagnostic = .{};
    {
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u", .{f.port()}), &d);
        defer c.close();
        try testing.expectEqual(@as(c_int, 1), try sockOpt(c, linux.SOL.SOCKET, linux.SO.KEEPALIVE));
    }
    {
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u keepalives=1 keepalives_idle=37 keepalives_interval=11 keepalives_count=4 tcp_user_timeout=2500", .{f.port()}), &d);
        defer c.close();
        try testing.expectEqual(@as(c_int, 1), try sockOpt(c, linux.SOL.SOCKET, linux.SO.KEEPALIVE));
        try testing.expectEqual(@as(c_int, 37), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE));
        try testing.expectEqual(@as(c_int, 11), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL));
        try testing.expectEqual(@as(c_int, 4), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.KEEPCNT));
        try testing.expectEqual(@as(c_int, 2500), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));
    }
    {
        // Off: nothing set, and the other options are not even read.
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u keepalives=0 keepalives_idle=junk tcp_user_timeout=2500", .{f.port()}), &d);
        defer c.close();
        try testing.expectEqual(@as(c_int, 0), try sockOpt(c, linux.SOL.SOCKET, linux.SO.KEEPALIVE));
        try testing.expectEqual(@as(c_int, 0), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));
    }
}

test "keepalives: a negative value is 0 on the socket, as libpq clamps it" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    defer f.finish();
    var buf: [256]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u tcp_user_timeout=-9", .{f.port()}), &d);
    defer c.close();
    try testing.expectEqual(@as(c_int, 0), try sockOpt(c, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT));
}

test "keepalives: a value the system refuses (0 or a negative idle time) fails the address, as libpq's failed setsockopt does" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{});
    var buf: [256]u8 = undefined;
    for ([_][]const u8{ "keepalives_idle=0", "keepalives_idle=-3", "keepalives_interval=0", "keepalives_count=-1" }) |opt| {
        var d: conn.Diagnostic = .{};
        try testing.expectError(error.ConnectionFailed, connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u {s}", .{ f.port(), opt }), &d));
        try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.unreachable_address, d.attemptList()[0].outcome);
    }
    f.finish();
}

test "keepalives: a value that is not an integer skips every TCP address, as libpq does" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [256]u8 = undefined;
    for ([_][]const u8{ "keepalives=on", "keepalives_idle=1x", "keepalives_interval=", "keepalives_count=99999999999", "tcp_user_timeout=soon" }) |opt| {
        var d: conn.Diagnostic = .{};
        try testing.expectError(error.ConnectionFailed, connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d} sslmode=disable user=u {s}", .{ f.port(), opt }), &d));
        const got = d.attemptList();
        try testing.expectEqual(@as(usize, 2), got.len);
        for (got) |a| try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.invalid_option, a.outcome);
    }
    f.finish();
    // Nothing was dialed.
    try testing.expectEqual(@as(usize, 0), f.accepted);
}

test "keepalives: a Unix socket ignores them, even values that are not integers" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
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
    var buf: [160]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u keepalives=junk tcp_user_timeout=soon", .{dir}), &d);
    if (got) |c| c.close() else |_| {}
    f.finish();
    _ = try got;
    try testing.expect(f.seen[0].done);
}

/// A connect whose environment holds `files` (the password database).
fn connectFiles(io: std.Io, info: []const u8, files: []const [2][]const u8, diag: *conn.Diagnostic) !*conn.Conn {
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = files };
    var p = try conninfo.parse(testing.allocator, info);
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, sc.environment("tester"), null);
    defer r.deinit();
    var cfg = try tc.of(testing.allocator, &r, .{});
    defer cfg.deinit();
    cfg.env = sc.environment("tester");
    return conn.connect(testing.allocator, io, &cfg, diag);
}

test "requirepeer: the Unix socket's server user, named by the password database, must match; a refusal ends the connect" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var dir_buf: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    const dir = try std.fmt.bufPrint(&dir_buf, "/tmp/pgconn-{x}", .{rnd});
    std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |e| return testkit.skip("cannot create {s} ({t})", .{ dir, e });
    defer std.Io.Dir.deleteDirAbsolute(io, dir) catch {};
    var path_buf: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/.s.PGSQL.6432", .{dir});
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    const ok: []const Step = &.{ .startup, .{ .send = trust_ok } };
    var f: Fake = undefined;
    // One script per accepted connection (a refused one is closed before
    // its startup packet).
    try f.startUnix(io, path, &.{ ok, ok, ok, ok, ok });
    var tcp: Fake = undefined;
    try tcp.start(io, &.{ok});
    const uid = std.os.linux.getuid();
    var pw_buf: [256]u8 = undefined;
    const passwd = try std.fmt.bufPrint(&pw_buf, "# local users\n+nis\nbroken line\nother:x:{d}:1::/:/bin/sh\nsrv:x:{d}:{d}:Server:/var/lib/srv:/bin/sh\nlater:x:{d}:1::/:/bin/sh\n", .{ uid +% 1, uid, uid, uid });
    const db: []const [2][]const u8 = &.{.{ "/etc/passwd", passwd }};
    var buf: [256]u8 = undefined;
    {
        var d: conn.Diagnostic = .{};
        const c = try connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer=srv", .{dir}), db, &d);
        c.close();
    }
    {
        // Not the user: refused with libpq's text, and the TCP host after it is not tried.
        var d: conn.Diagnostic = .{};
        try testing.expectError(error.RequirePeerMismatch, connectFiles(io, try std.fmt.bufPrint(&buf, "host={s},127.0.0.1 port=6432,{d} user=u requirepeer=postgres", .{ dir, tcp.port() }), db, &d));
        try testing.expectEqualStrings("requirepeer specifies \"postgres\", but actual peer user name is \"srv\"", d.message());
        try testing.expectEqual(@as(usize, 1), d.attemptList().len);
    }
    {
        var d: conn.Diagnostic = .{};
        const none: []const [2][]const u8 = &.{.{ "/etc/passwd", "other:x:0:0::/:/bin/sh\n" }};
        try testing.expectError(error.PeerUserUnknown, connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer=srv", .{dir}), none, &d));
        var want: [64]u8 = undefined;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "local user with ID {d} does not exist", .{uid}), d.message());
    }
    {
        var d: conn.Diagnostic = .{};
        try testing.expectError(error.PeerUserLookupFailed, connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer=srv", .{dir}), &.{}, &d));
        var want: [64]u8 = undefined;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "could not look up local user ID {d}", .{uid}), d.message());
    }
    {
        // Empty: no check (no password database needed).
        var d: conn.Diagnostic = .{};
        const c = try connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer=", .{dir}), &.{}, &d);
        c.close();
    }
    f.finish();
    {
        // A TCP connection ignores it.
        var d: conn.Diagnostic = .{};
        const c = try connectFiles(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=u sslmode=disable requirepeer=nobody", .{tcp.port()}), &.{}, &d);
        c.close();
    }
    tcp.finish();
    try testing.expectEqual(@as(usize, 1), tcp.accepted);
}

test "requirepeer: the password database's lines as getpwuid reads them; a message too long for the diagnostic is cut" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var dir_buf: [64]u8 = undefined;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    const dir = try std.fmt.bufPrint(&dir_buf, "/tmp/pgconn-{x}", .{rnd});
    std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |e| return testkit.skip("cannot create {s} ({t})", .{ dir, e });
    defer std.Io.Dir.deleteDirAbsolute(io, dir) catch {};
    var path_buf: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/.s.PGSQL.6432", .{dir});
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    const ok: []const Step = &.{ .startup, .{ .send = trust_ok } };
    var f: Fake = undefined;
    try f.startUnix(io, path, &.{ ok, ok, ok });
    const uid = std.os.linux.getuid();
    const gid = std.os.linux.getgid();
    // Before the user's line: a line with a user ID but no more fields
    // after it, an empty name, comment, NIS "+" and "-" lines holding the
    // user's ID, an ID that is no number, one past 32 bits, and (when the
    // group's ID differs from the user's) the group's line, which names
    // nobody that matters. Only "srv" is the user.
    var grp_buf: [48]u8 = undefined;
    const grp = if (gid != uid) try std.fmt.bufPrint(&grp_buf, "grp:x:{d}:1::/:/bin/sh\n", .{gid}) else "";
    var pw_buf: [512]u8 = undefined;
    const passwd = try std.fmt.bufPrint(&pw_buf, "one:x\n:x:{[u]d}:1::/:/bin/sh\n#c:x:{[u]d}:1::/:/bin/sh\n+n:x:{[u]d}:1::/:/bin/sh\n-n:x:{[u]d}:1::/:/bin/sh\n" ++
        "bad:x:notanumber:1::/:/bin/sh\nbig:x:99999999999:1::/:/bin/sh\n{[grp]s}srv:x:{[u]d}:{[g]d}::/:/bin/sh\n", .{ .u = uid, .g = gid, .grp = grp });
    const db: []const [2][]const u8 = &.{.{ "/etc/passwd", passwd }};
    var buf: [512]u8 = undefined;
    {
        var d: conn.Diagnostic = .{};
        const c = try connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer=srv", .{dir}), db, &d);
        c.close();
    }
    {
        // A name that does not fit the diagnostic: its text is cut at the buffer, not lost.
        var d: conn.Diagnostic = .{};
        const long: [300]u8 = @splat('x');
        try testing.expectError(error.RequirePeerMismatch, connectFiles(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 user=u requirepeer={s}", .{ dir, long }), db, &d));
        try testing.expectEqual(@as(usize, 256), d.message().len);
        try testing.expect(std.mem.startsWith(u8, d.message(), "requirepeer specifies \"xxxx"));
    }
    f.finish();
}

test "requirepeer: a caller's dialer has no peer to ask" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var rd: RouteDialer = .{ .ports = &.{f.port()} };
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.RequirePeerUnsupported, connectWith(io, "host=/tmp/nowhere port=6432 user=u requirepeer=srv", &d, .{ .dial = rd.dialer() }));
    f.finish();
}

test "encryptPassword: SCRAM's secret is made of the SASLprep'd password" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u", .{f.port()}), &d);
    // A SOFT HYPHEN is mapped to nothing (RFC 4013 §2.1): the secret is that of "pass".
    const secret = try c.encryptPassword(testing.allocator, "pa\u{00AD}ss", "u", .scram_sha_256);
    defer testing.allocator.free(secret);
    c.close();
    f.finish();
    const prefix = "SCRAM-SHA-256$4096:";
    try testing.expect(std.mem.startsWith(u8, secret, prefix));
    const salt_b64 = secret[prefix.len..][0..std.mem.indexOfScalar(u8, secret[prefix.len..], '$').?];
    var salt: [16]u8 = undefined;
    try std.base64.standard.Decoder.decode(&salt, salt_b64);
    var out: [scram.max_secret_len]u8 = undefined;
    try testing.expectEqualStrings(try scram.buildSecret(&out, "pass", &salt, 4096), secret);
}

/// A one-step GSS-API stand-in that remembers the target it was started for.
const TargetGss = struct {
    target_buf: [64]u8 = undefined,
    target_len: usize = 0,

    fn provider(m: *TargetGss) gss.Provider {
        return .{ .ctx = m, .has_credentials = hasCreds, .start = start };
    }
    fn hasCreds(_: ?*anyopaque) bool {
        return true;
    }
    fn start(ctx: ?*anyopaque, _: std.mem.Allocator, t: gss.Target) gss.Error!gss.Context {
        const m: *TargetGss = @ptrCast(@alignCast(ctx.?));
        @memcpy(m.target_buf[0..t.service_host.len], t.service_host);
        m.target_len = t.service_host.len;
        return .{ .ptr = m, .vtable = &vtable };
    }
    const vtable: gss.Context.VTable = .{ .step = step, .wrap = wrap, .unwrap = wrap, .max_plain = maxPlain, .deinit = deinit };
    fn step(_: *anyopaque, _: std.mem.Allocator, _: ?[]const u8) gss.Error!gss.Step {
        return .{ .complete = true };
    }
    fn wrap(_: *anyopaque, _: std.mem.Allocator, _: []const u8) gss.Error![]u8 {
        return error.GssFailed;
    }
    fn maxPlain(_: *anyopaque, max: usize) usize {
        return max;
    }
    fn deinit(_: *anyopaque) void {}
};

test "GSS authentication: with no host given the target is krbsrvname@localhost, as PQhost names it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x07") ++ trust_ok } }});
    var rd: RouteDialer = .{ .ports = &.{f.port()} };
    var m: TargetGss = .{};
    var d: conn.Diagnostic = .{};
    // A hand-built host entry with neither name nor address (the connection string always names one).
    const hosts = [_]Config.Host{.{ .port = .{ .number = 1 } }};
    const c = try connectWith(io, "user=u sslmode=disable gssencmode=disable", &d, .{ .hosts = @as([]const Config.Host, &hosts), .dial = rd.dialer(), .gss = m.provider() });
    c.close();
    f.finish();
    try testing.expectEqualStrings("postgres@localhost", m.target_buf[0..m.target_len]);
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
    // Behind an N too (stricter than libpq, SPEC "SSLRequest"): the server
    // has nothing to say before our startup packet.
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "N" ++ trust_ok } }}, "host=127.0.0.1 port={d} sslmode=prefer", error.ProtocolViolation);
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
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{dead_port}), &d2);
    try testing.expectError(error.ConnectionFailed, got);
    try testing.expectEqual(conn.Diagnostic.Cause.no_answer, d2.cause(error.ConnectionFailed));
    // The verdict of the last host counts, not the first: a dead port, then a host starting up.
    var a: Fake = undefined;
    try a.start(io, &.{&.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }});
    var d3: conn.Diagnostic = .{};
    const got3 = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ dead_port, a.port() }), &d3);
    if (got3) |c3| c3.close() else |_| {}
    a.finish();
    const e3 = if (got3) |_| return error.TestUnexpectedResult else |e| e;
    try testing.expectEqual(conn.Diagnostic.Cause.starting_up, d3.cause(e3));
}

fn expectCause(script: []const Step, comptime info_fmt: []const u8, want: conn.Diagnostic.Cause) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{script});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, info_fmt, .{f.port()}), &d);
    if (got) |c| c.close() else |_| {}
    f.finish();
    const e = if (got) |_| return error.TestUnexpectedResult else |e| e;
    try testing.expectEqual(want, d.cause(e));
}

test "Diagnostic.cause: what a user is told about a failed connect" {
    const plain = "host=127.0.0.1 port={d} sslmode=disable";
    const C = conn.Diagnostic.Cause;
    try expectCause(&.{ .startup, .{ .send = errorFields("28P01", "password authentication failed for user \"x\"") } }, plain, C.wrong_password);
    try expectCause(&.{ .startup, .{ .send = errorFields("28000", "no pg_hba.conf entry for host") } }, plain, C.not_allowed);
    try expectCause(&.{ .startup, .{ .send = errorFields("3D000", "database \"x\" does not exist") } }, plain, C.no_such_database);
    try expectCause(&.{ .startup, .{ .send = errorFields("53300", "sorry, too many clients already") } }, plain, C.too_many_connections);
    try expectCause(&.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }, plain, C.starting_up);
    try expectCause(&.{ .startup, .{ .send = errorFields("XX000", "something else") } }, plain, C.other);
    try expectCause(&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x03") } }, plain, C.password_required);
    try expectCause(&.{ .ssl_request, .{ .send = "N" } }, "host=127.0.0.1 port={d} sslmode=require", C.no_encryption);
    // a protocol error is none of the named causes
    try expectCause(&.{ .ssl_request, .{ .send = "X" } }, "host=127.0.0.1 port={d} sslmode=prefer", C.other);
}

test "Diagnostic.cause: a diagnostic with no attempt, and errors outside the connect" {
    const d: conn.Diagnostic = .{};
    try testing.expectEqual(conn.Diagnostic.Cause.other, d.cause(error.ConnectionFailed));
    try testing.expectEqual(conn.Diagnostic.Cause.other, d.cause(error.ServerError));
    try testing.expectEqual(conn.Diagnostic.Cause.certificate_not_trusted, d.cause(error.ServerNameMismatch));
    try testing.expectEqual(conn.Diagnostic.Cause.certificate_not_trusted, d.cause(error.ServerCertificateInvalid));
    try testing.expectEqual(conn.Diagnostic.Cause.no_encryption, d.cause(error.GssEncryptionRequired));
    try testing.expectEqual(conn.Diagnostic.Cause.other, d.cause(error.OutOfMemory));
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
fn withQueries(io: std.Io, f: *Fake, after: []const Step, options: anytype) !*conn.Conn {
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
    fn handle(ctx: ?*anyopaque, n: *const @import("server_error.zig").ServerError) void {
        const self: *Notices = @ptrCast(@alignCast(ctx.?));
        self.count += 1;
        if (n.field('C')) |c| @memcpy(&self.last_code, c[0..5]);
        var w: std.Io.Writer = .fixed(&self.last_text);
        n.write(testing.allocator, &w, .{}) catch {};
        self.last_text_len = w.end;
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
    }, .{ .notice_handler = conn.NoticeHandler{ .ctx = &notices, .handle = Notices.handle } });
    {
        var r = try conn.libpq.exec(c, "SELECT 42");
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
        var r = try conn.libpq.exec(c, "SELECT 1/0");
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
        var r = try conn.libpq.exec(c, "SELECT pg_terminate_backend(pg_backend_pid())");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
    }
    try testing.expect(c.broken);
    try testing.expectError(error.ConnectionBroken, conn.libpq.exec(c, "SELECT 1"));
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
        var r = try conn.libpq.execParams(c, "SELECT $1::int", .{ .types = &.{23}, .values = &.{"42"} });
        defer r.deinit();
        try testing.expectEqualStrings("42", r.value(0, 0).?);
    }
    {
        var r = try conn.libpq.prepare(c, "s", "SELECT 1", &.{});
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
    try testing.expectError(error.EmbeddedNul, conn.libpq.exec(c, "SELECT \x00"));
    try testing.expectError(error.EmbeddedNul, conn.libpq.execParams(c, "SELECT 1", .{ .types = &.{}, .values = &.{"a"}, .formats = &.{ .text, .text } }) catch |e| switch (e) {
        error.InvalidArgument => error.EmbeddedNul,
        else => e,
    });
    try testing.expectError(error.InvalidArgument, conn.libpq.execPrepared(c, "s", .{ .types = &.{23} }));
    try testing.expectError(error.EmbeddedNul, conn.libpq.prepare(c, "s\x00", "SELECT 1", &.{}));
    // Only the next query reaches the server.
    var r = try conn.libpq.exec(c, "SELECT 42");
    r.deinit();
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 1), f.seen[0].reads.load(.monotonic));
}

test "a value larger than the read buffer; the message limit; a COPY OUT left by the next exec" {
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
            .{ .send = msg('H', "\x00\x00\x01\x00\x00") ++ msg('d', "1\n") ++ msg('c', "") ++ msg('C', "COPY 1\x00") ++ msg('Z', "I") },
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x00\x012") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
        }, .{});
        var r = try conn.libpq.exec(c, "SELECT repeat('x', 200000)");
        try testing.expectEqual(@as(usize, big_len), r.value(0, 0).?.len);
        r.deinit();
        var copy = try conn.libpq.exec(c, "COPY (SELECT 1) TO STDOUT");
        try testing.expectEqual(@import("query.zig").Status.copy_out, copy.status);
        try testing.expectEqual(@as(usize, 1), copy.nfields());
        copy.deinit();
        // libpq's PQexecStart: the COPY OUT's remaining data is dropped,
        // its command read to the end, then the next one runs.
        var next = try conn.libpq.exec(c, "SELECT 2");
        try testing.expectEqualStrings("2", next.value(0, 0).?);
        next.deinit();
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ big_row },
        }, .{ .max_message_len = 1000 });
        // libpq's shape: the command's error result with libpq's words for a
        // buffer it cannot have (the native API returns error.MessageTooLarge).
        var r = try conn.libpq.exec(c, "SELECT repeat('x', 200000)");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expectEqualStrings("cannot allocate memory for input buffer\n", r.error_message);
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
    try testing.expectError(error.ProtocolViolation, conn.libpq.exec(c, "SELECT 1"));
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
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.timed_out, d.attemptList()[0].outcome);
    try testing.expectEqual(conn.Diagnostic.Attempt.Verdict.connected, d.attemptList()[1].outcome);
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
    const options = .{ .env = env.sc.environment("tester") };
    const c = try tc.connect(testing.allocator, io, &r, options, &d);
    const token = c.cancelToken().?;
    // The token is a value: it outlives the connection (and the scripted
    // server serves one connection at a time).
    c.close();
    try tc.cancel(testing.allocator, io, &r, options, &token, &d);
    // A server that answers with a byte instead of closing.
    try testing.expectError(error.UnexpectedCancelResponse, tc.cancel(testing.allocator, io, &r, options, &token, &d));
    f.finish();
    try testing.expectEqual(@as(i32, 12345), f.seen[1].cancel_pid);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", f.seen[1].cancel_key[0..f.seen[1].cancel_key_len]);
    try testing.expectEqual(@as(usize, 0), f.unexpected);
    // A token for a host this configuration does not have.
    var bad = token;
    bad.host_index = 5;
    try testing.expectError(error.InvalidCancelToken, tc.cancel(testing.allocator, io, &r, options, &bad, &d));
    // Nobody listens at the token's address any more.
    try testing.expectError(error.ConnectionFailed, tc.cancel(testing.allocator, io, &r, options, &token, &d));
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
    var r = (try conn.libpq.getResult(c)) orelse return error.TestUnexpectedResult;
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
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try conn.libpq.sendQuery(c, "SELECT 42; SET x = 1");
    try testing.expectError(error.CommandInProgress, conn.libpq.sendQuery(c, "SELECT 2"));
    try testing.expectError(error.CommandInProgress, conn.libpq.enterPipelineMode(c));
    try testing.expectEqual(conn.TransactionStatus.active, c.transactionStatus());
    try expectNext(c, .tuples_ok);
    try expectNext(c, .command_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    try testing.expect((try conn.libpq.getResult(c)) == null);
    // Sent and not taken: the next exec drops it.
    try conn.libpq.sendQuery(c, "SELECT 42");
    var r = try conn.libpq.exec(c, "SELECT 7");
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
    try conn.libpq.enterPipelineMode(c);
    try testing.expectEqual(@import("query.zig").PipelineStatus.on, conn.libpq.pipelineStatus(c));
    try conn.libpq.sendQueryParams(c, "SELECT 42", .{});
    try conn.libpq.sendQueryParams(c, "SELECT 1/0", .{});
    try conn.libpq.sendPrepare(c, "p", "SELECT 3", &.{});
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.sendQuery(c, "SELECT 1"));
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.exec(c, "SELECT 1"));
    try testing.expectError(error.CommandInProgress, conn.libpq.exitPipelineMode(c));
    try conn.libpq.pipelineSync(c);
    try expectNext(c, .tuples_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try expectNext(c, .fatal_error);
    try testing.expectEqual(@import("query.zig").PipelineStatus.aborted, conn.libpq.pipelineStatus(c));
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try expectNext(c, .pipeline_aborted);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try expectNext(c, .pipeline_sync);
    try testing.expectEqual(@import("query.zig").PipelineStatus.on, conn.libpq.pipelineStatus(c));
    try testing.expect((try conn.libpq.getResult(c)) == null);
    // Buffered until sent: sendPipelineSync, then flush.
    try conn.libpq.sendPrepare(c, "q", "SELECT 4", &.{});
    try conn.libpq.sendPipelineSync(c);
    try c.flush();
    try expectNext(c, .command_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try expectNext(c, .pipeline_sync);
    try conn.libpq.exitPipelineMode(c);
    try testing.expectError(error.NotInPipelineMode, conn.libpq.pipelineSync(c));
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
    try testing.expect(!(try conn.libpq.isBusy(c)));
    try conn.libpq.sendQuery(c, "SELECT 42");
    try testing.expect(try conn.libpq.isBusy(c));
    try conn.libpq.consumeInput(c, .fromMilliseconds(20));
    try testing.expect(try conn.libpq.isBusy(c));
    while (try conn.libpq.isBusy(c)) try conn.libpq.consumeInput(c, null);
    try expectNext(c, .tuples_ok);
    try testing.expect(!(try conn.libpq.isBusy(c)));
    try testing.expect((try conn.libpq.getResult(c)) == null);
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
    try conn.libpq.sendQuery(c, "SELECT 1");
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
    }
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try testing.expectError(error.ConnectionBroken, conn.libpq.sendQuery(c, "SELECT 1"));
    try testing.expectError(error.ConnectionBroken, conn.libpq.enterPipelineMode(c));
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
    try conn.libpq.sendFlushRequest(c);
    try expectReads(&f, 1);
    try conn.libpq.sendQuery(c, "SELECT 42");
    // Nothing waited on the reply: the query went out with the send.
    try expectReads(&f, 2);
    try testing.expectError(error.CommandInProgress, conn.libpq.sendFlushRequest(c));
    try expectNext(c, .tuples_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    c.close();
    finishQueries(&f);
}

test "the extended synchronous calls are refused in pipeline mode before anything is sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{}, .{});
    try conn.libpq.enterPipelineMode(c);
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.execParams(c, "SELECT 1", .{}));
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.prepare(c, "s", "SELECT 1", &.{}));
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.execPrepared(c, "s", .{}));
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.describePrepared(c, "s"));
    try testing.expectError(error.NotAllowedInPipelineMode, conn.libpq.closePortal(c, "p"));
    try testing.expectEqual(@as(usize, 0), c.m.queued());
    try conn.libpq.exitPipelineMode(c);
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
    }, .{ .notice_handler = conn.NoticeHandler{ .ctx = &notices, .handle = Notices.handle } });
    try conn.libpq.sendQuery(c, "SELECT 42");
    try expectNext(c, .tuples_ok);
    // The notice came behind the result and is taken at once (pqParseInput3
    // takes notices in any state); the ReadyForQuery waits.
    try testing.expectEqual(@as(usize, 1), notices.count);
    try testing.expectEqual(conn.TransactionStatus.active, c.transactionStatus());
    try testing.expect((try c.nextNotification()) == null);
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    try testing.expect((try conn.libpq.getResult(c)) == null);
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
    }, .{ .notice_handler = conn.NoticeHandler{ .ctx = &notices, .handle = Notices.handle } });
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
    try conn.libpq.sendQuery(c, "SELECT 42");
    try conn.libpq.consumeInput(c, .fromMilliseconds(150));
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expect(try conn.libpq.isBusy(c));
    try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 150);
    while (try conn.libpq.isBusy(c)) try conn.libpq.consumeInput(c, null);
    var r = (try conn.libpq.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqualStrings("42", r.value(0, 0).?);
    try testing.expect((try conn.libpq.getResult(c)) == null);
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
        var r = try conn.libpq.exec(c, "SELECT 1 FRM t");
        defer r.deinit();
        try testing.expectEqualStrings(at_frm, r.error_message);
        try testing.expectEqualStrings(at_frm, conn.libpq.errorMessage(c));
        const v = try r.verboseErrorMessage(testing.allocator, .verbose, .always);
        defer testing.allocator.free(v);
        try testing.expectEqualStrings("ERROR:  42601: syntax error at or near \"FRM\"\nLINE 1: SELECT 1 FRM t\n                 ^\n", v);
        const q = try r.verboseErrorMessage(testing.allocator, .sqlstate, .never);
        defer testing.allocator.free(q);
        try testing.expectEqualStrings("ERROR:  42601\n", q);
    }
    {
        var r = try conn.libpq.exec(c, "SELECT 42");
        defer r.deinit();
        // A new command cycle clears the connection's text.
        try testing.expectEqualStrings("", conn.libpq.errorMessage(c));
        try testing.expectEqualStrings("", r.error_message);
        try testing.expectError(error.NotAnErrorResult, r.verboseErrorMessage(testing.allocator, .default, .errors));
    }
    try testing.expectEqual(@import("message.zig").Verbosity.default, conn.libpq.setErrorVerbosity(c, .terse));
    {
        var r = try conn.libpq.exec(c, "SELECT 1 FRM t");
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  syntax error at or near \"FRM\" at character 10\n", r.error_message);
    }
    _ = conn.libpq.setErrorVerbosity(c, .default);
    {
        // libpq keeps no query text for a prepared statement's execution.
        var r = try conn.libpq.execPrepared(c, "s", .{});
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
    var set = try conn.libpq.exec(c, "SET client_encoding = 'LATIN1'");
    set.deinit();
    // By byte: character 3 is the line break, so the cursor stays on line 1.
    var r = try conn.libpq.exec(c, "\xc3\xa9\nx");
    defer r.deinit();
    try testing.expectEqualStrings("ERROR:  bad\nLINE 1: \xc3\xa9\n          ^\n", r.error_message);
    c.close();
    finishQueries(&f);
}

test "a lost connection's result: libpq's text for a closed connection, after the server's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('E', "SFATAL\x00C57P01\x00Mterminating\x00\x00") },
        .hangup,
    }, .{});
    var r = try conn.libpq.exec(c, "SELECT 1");
    defer r.deinit();
    // libpq's words for a server that closed the connection (pqReadData).
    try testing.expectEqualStrings("FATAL:  terminating\nserver closed the connection unexpectedly\n\tThis probably means the server terminated abnormally\n\tbefore or while processing the request.\n", r.error_message);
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
        var r = try conn.libpq.exec(c, "SELECT 1");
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
        try testing.expectError(error.ProtocolViolation, conn.libpq.exec(c, "SELECT 1"));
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
    try testing.expectError(error.TooLarge, conn.libpq.execParams(c, "SELECT $1, $2, $3", .{ .values = &.{ huge, huge, huge } }));
    // The connection is clean: the next query goes alone.
    var r = try conn.libpq.exec(c, "SELECT 42");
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
    try testing.expectError(error.InvalidCancelToken, tc.cancel(testing.allocator, io, &res, .{}, &token, null));
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 1), f.seen[0].reads.load(.monotonic));
}

// ── mutation run 2026-11-30, batch B: queries and replies (part X) ──

const x_startup = @import("startup.zig");
const x_tlsclient = @import("tlsclient");
const x_message = @import("message.zig");

inline fn xSince(io: std.Io, t0: std.Io.Timestamp) i64 {
    return t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
}

/// A DataRow of one value whose message has `payload_len` payload bytes.
fn xDataRow(gpa: std.mem.Allocator, payload_len: usize) ![]u8 {
    const out = try gpa.alloc(u8, 5 + payload_len);
    out[0] = 'D';
    std.mem.writeInt(u32, out[1..5], @intCast(payload_len + 4), .big);
    std.mem.writeInt(u16, out[5..7], 1, .big);
    std.mem.writeInt(u32, out[7..11], @intCast(payload_len - 6), .big);
    @memset(out[11..], 'v');
    return out;
}

const x_long_text: [300]u8 = @splat('x');

test "Diagnostic: a code that is not five bytes is no SQLSTATE; a long message is cut to what the buffer holds" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { reply: []const u8, sqlstate: ?[]const u8, message_len: usize };
    const cases = [_]Case{
        .{ .reply = errorFields("28000", "a" ++ &x_long_text), .sqlstate = "28000", .message_len = 256 },
        .{ .reply = errorFields("1234567", "m"), .sqlstate = null, .message_len = 1 },
        .{ .reply = msg('E', "SFATAL\x00Mno code\x00\x00"), .sqlstate = null, .message_len = 7 },
    };
    inline for (cases) |case| {
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = case.reply } }});
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const got = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}), &d);
        f.finish();
        try testing.expectError(error.ServerError, got);
        if (case.sqlstate) |s| try testing.expectEqualStrings(s, &d.sqlstate.?) else try testing.expect(d.sqlstate == null);
        try testing.expectEqual(case.message_len, d.message().len);
    }
}

test "a connection that ended: isBusy is false (PQisBusy), the calls refuse, the lost result is still given once" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .hangup }, .{});
    try conn.libpq.sendQuery(c, "SELECT 1");
    // The end of the stream is noticed, not an error of consumeInput.
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try testing.expect(c.broken);
    try testing.expect(!(try conn.libpq.isBusy(c)));
    try testing.expectError(error.ConnectionBroken, conn.libpq.consumeInput(c, .fromMilliseconds(50)));
    try testing.expectError(error.ConnectionBroken, c.waitNotification(.fromMilliseconds(50)));
    try testing.expectError(error.ConnectionBroken, conn.libpq.sendFlushRequest(c));
    try testing.expectError(error.ConnectionBroken, conn.libpq.sendPipelineSync(c));
    try testing.expectError(error.ConnectionBroken, conn.libpq.pipelineSync(c));
    try expectNext(c, .fatal_error);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    c.close();
    finishQueries(&f);
}

test "waitNotification gives a NOTIFY that was queued before the connection ended" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .send = msg('A', "\x00\x00\x00\x01ch\x00one\x00") },
        .hangup,
    }, .{});
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try testing.expect(c.broken);
    var n = (try c.waitNotification(.fromMilliseconds(100))).?;
    try testing.expectEqualStrings("one", n.payload);
    n.deinit(testing.allocator);
    try testing.expectError(error.ConnectionBroken, c.waitNotification(.fromMilliseconds(100)));
    c.close();
    finishQueries(&f);
}

/// A connection whose server dropped it with the client's last bytes unread
/// (a flush request it never read): the peer answers with a reset, so the
/// next write is refused. `pipeline`: in pipeline mode.
fn xResetPeer(io: std.Io, f: *Fake, pipeline: bool) !*conn.Conn {
    const c = try withQueries(io, f, &.{ .{ .sleep = 100 }, .hangup }, .{});
    errdefer c.close();
    if (pipeline) try conn.libpq.enterPipelineMode(c);
    try conn.libpq.sendFlushRequest(c);
    try c.flush();
    try io.sleep(.fromMilliseconds(250), .awake);
    return c;
}

test "a write the peer refuses breaks the connection, whichever call made it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        // sendQuery's flush.
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, false);
        try testing.expectError(error.ConnectionLost, conn.libpq.sendQuery(c, "SELECT 1"));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        // A request larger than the write buffer fails inside the encoder.
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, false);
        const big = try testing.allocator.alloc(u8, 1 << 20);
        defer testing.allocator.free(big);
        @memset(big, 'a');
        try testing.expectError(error.ConnectionLost, conn.libpq.sendQuery(c, big));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        // getResult flushes what a pipeline left buffered: its failure is the lost result.
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, true);
        try conn.libpq.sendQueryParams(c, "SELECT 1", .{});
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, true);
        try conn.libpq.sendQueryParams(c, "SELECT 1", .{});
        try testing.expectError(error.ConnectionLost, conn.libpq.consumeInput(c, .fromMilliseconds(100)));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, true);
        try conn.libpq.sendFlushRequest(c);
        try testing.expectError(error.ConnectionLost, c.waitNotification(.fromMilliseconds(100)));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        // exitPipelineMode sends what is buffered.
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, true);
        try conn.libpq.sendFlushRequest(c);
        try testing.expectError(error.ConnectionLost, conn.libpq.exitPipelineMode(c));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        // pipelineSync sends the sync point.
        var f: Fake = undefined;
        const c = try xResetPeer(io, &f, true);
        try testing.expectError(error.ConnectionLost, conn.libpq.pipelineSync(c));
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
}

test "a reset while waiting for input ends the connection quietly, as the end of the stream does" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{ .{ .sleep = 100 }, .hangup }, .{});
    try conn.libpq.sendFlushRequest(c);
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try testing.expect(c.broken);
    c.close();
    finishQueries(&f);
}

test "a message cut off by the end of the stream is the lost connection's result" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = "D\x00\x00\x00\x64xxxxxxxxxx" },
        .hangup,
    }, .{});
    try conn.libpq.sendQuery(c, "SELECT 1");
    {
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqual(@as(usize, 0), r.error_fields.len);
    }
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try testing.expect(c.broken);
    c.close();
    finishQueries(&f);
}

const x_z_big: [5 + 200_000]u8 = blk: {
    var a: [5 + 200_000]u8 = @splat('x');
    a[0] = 'Z';
    std.mem.writeInt(u32, a[1..5], 200_004, .big);
    break :blk a;
};

test "a header or message the protocol does not allow breaks the connection, small or large; no Terminate goes to a broken one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A length below 4; a ReadyForQuery without its status; one 200 kB long.
    // libpq answers the first and the last with its desync text as the
    // command's error result; the second has no libpq text and stays an error.
    const bad = [_][]const u8{ "Z\x00\x00\x00\x02", msg('Z', ""), &x_z_big };
    const as_result = [_]bool{ true, false, true };
    // libpq's sentence, the length as the header holds it (big endian, the
    // length field included) -- fe-protocol3.c handleSyncLoss.
    const sync_text = [_][]const u8{
        "lost synchronization with server: got message type \"Z\", length 2\n",
        "",
        "lost synchronization with server: got message type \"Z\", length 200004\n",
    };
    inline for (bad, as_result, sync_text) |reply, res, text| {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = reply } }, .{});
        if (res) {
            var r = try conn.libpq.exec(c, "SELECT 1");
            defer r.deinit();
            try testing.expectEqual(Status.fatal_error, r.status);
            try testing.expectEqualStrings(text, r.error_message);
        } else {
            try testing.expectError(error.ProtocolViolation, conn.libpq.exec(c, "SELECT 1"));
        }
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    // libpq sends Terminate only on a connection that is still good: the
    // script waits for an X that must not come.
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = "Z\x00\x00\x00\x02" }, .{ .read = 'X' } }, .{});
    {
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
    }
    c.close();
    finishQueries(&f);
    try testing.expect(!f.seen[0].done);
    try testing.expectEqual(@as(usize, 1), f.seen[0].reads.load(.monotonic));
}

test "close sends Terminate" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{.{ .read = 'X' }}, .{});
    c.close();
    finishQueries(&f);
    try testing.expect(f.seen[0].done);
}

test "max_message_len: a message of exactly that size is taken, one byte more is refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const v994: [994]u8 = @splat('v');
    const v995: [995]u8 = @splat('v');
    {
        // The DataRow's payload: 2 + 4 + 994 = 1000.
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x03\xe2" ++ &v994) ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
        }, .{ .max_message_len = 1000 });
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(@as(usize, 994), r.value(0, 0).?.len);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x03\xe3" ++ &v995) },
        }, .{ .max_message_len = 1000 });
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
}

test "libpq's desync guard: over 30000 bytes only the long message types are believed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A NoticeResponse is long ('N'): 30000 + 1 bytes is taken. A ParameterStatus
    // ('S') is short: a length of exactly 30000 (field included) is taken, 30001 is
    // libpq's "lost synchronization", as a result through `pg.libpq` and as
    // ProtocolViolation through the native API.
    const name = "xxxxxxxxxx";
    const pad_ok: [30000 - 4 - name.len - 2]u8 = @splat('v'); // 'S' payload: name\0 value\0
    const pad_over: [30001 - 4 - name.len - 2]u8 = @splat('v');
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('S', name ++ "\x00" ++ &pad_ok ++ "\x00") ++ msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x00\x011") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
        }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqualStrings("1", r.value(0, 0).?);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('S', name ++ "\x00" ++ &pad_over ++ "\x00") },
        }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
        try testing.expectEqualStrings("lost synchronization with server: got message type \"S\", length 30001\n", r.error_message);
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        // A long type over the limit: taken.
        const long_text: [30001]u8 = @splat('n');
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('N', "SNOTICE\x00C00000\x00M" ++ &long_text ++ "\x00\x00") ++ msg('T', rd_one_int) ++ msg('D', "\x00\x01\x00\x00\x00\x011") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
        }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqualStrings("1", r.value(0, 0).?);
        c.close();
        finishQueries(&f);
    }
}

test "an unknown message type in a query: libpq's text through pg.libpq" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('~', "abc") },
    }, .{});
    var r = try conn.libpq.exec(c, "SELECT 1");
    defer r.deinit();
    try testing.expectEqual(@import("query.zig").Status.fatal_error, r.status);
    try testing.expectEqualStrings("unexpected response from server; first received character was \"~\"\n", r.error_message);
    c.close();
    finishQueries(&f);
}

fn xParameterStatus(gpa: std.mem.Allocator, list: *std.ArrayList(u8), name: []const u8, value: []const u8) !void {
    try list.append(gpa, 'S');
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(name.len + value.len + 2 + 4), .big);
    try list.appendSlice(gpa, &len);
    try list.appendSlice(gpa, name);
    try list.append(gpa, 0);
    try list.appendSlice(gpa, value);
    try list.append(gpa, 0);
}

test "at most 256 distinct ParameterStatus names: the 256th is kept, a 257th is refused, a known one is always updated" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The login reported server_version: one name is taken.
    const room = x_startup.max_parameters - 1;
    for ([_]usize{ room, room + 1 }) |count| {
        var many: std.ArrayList(u8) = .empty;
        defer many.deinit(testing.allocator);
        var name_buf: [16]u8 = undefined;
        for (0..count) |i| try xParameterStatus(testing.allocator, &many, try std.fmt.bufPrint(&name_buf, "p{d}", .{i}), "v");
        try xParameterStatus(testing.allocator, &many, "p0", "w");
        try many.appendSlice(testing.allocator, one_row ++ msg('Z', "I"));
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = many.items } }, .{});
        if (count == room) {
            var r = try conn.libpq.exec(c, "SELECT 1");
            r.deinit();
            try testing.expectEqual(@as(usize, x_startup.max_parameters), c.parameters.count());
            try testing.expectEqualStrings("w", c.parameter("p0").?);
            try testing.expect(!c.broken);
        } else {
            try testing.expectError(error.ProtocolViolation, conn.libpq.exec(c, "SELECT 1"));
            try testing.expect(c.broken);
        }
        c.close();
        finishQueries(&f);
    }
}

test "a full NOTIFY queue drops its oldest only when that many are waiting, not for the ones already taken" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .send = msg('A', "\x00\x00\x00\x01ch\x001\x00") ++ msg('A', "\x00\x00\x00\x01ch\x002\x00") },
        .{ .sleep = 100 },
        .{ .send = msg('A', "\x00\x00\x00\x01ch\x003\x00") },
    }, .{ .max_pending_notifications = 2 });
    var n1 = (try c.waitNotification(.fromSeconds(5))).?;
    try testing.expectEqualStrings("1", n1.payload);
    n1.deinit(testing.allocator);
    // The third arrives with one waiting (2 was not taken): room for both.
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try testing.expectEqual(@as(u64, 0), c.notifications_dropped);
    var n2 = (try c.waitNotification(.fromSeconds(5))).?;
    try testing.expectEqualStrings("2", n2.payload);
    n2.deinit(testing.allocator);
    var n3 = (try c.waitNotification(.fromSeconds(5))).?;
    try testing.expectEqualStrings("3", n3.payload);
    n3.deinit(testing.allocator);
    c.close();
    finishQueries(&f);
}

test "transaction status after an error in a transaction; the context setting applies to the next results" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const failure = msg('E', "SERROR\x00Mboom\x00Wctx\x00\x00");
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' }, .{ .send = failure ++ msg('Z', "E") },
        .{ .read = 'Q' }, .{ .send = failure ++ msg('Z', "I") },
    }, .{});
    try testing.expectEqual(x_message.ContextVisibility.errors, conn.libpq.setErrorContextVisibility(c, .never));
    {
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  boom\n", r.error_message);
        try testing.expectEqual(conn.TransactionStatus.in_error, c.transactionStatus());
    }
    try testing.expectEqual(x_message.ContextVisibility.never, conn.libpq.setErrorContextVisibility(c, .errors));
    {
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  boom\nCONTEXT:  ctx\n", r.error_message);
        try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    }
    c.close();
    finishQueries(&f);
}

test "Describe and Close are different messages (protocol documentation: D and C)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'D' }, .{ .read = 'S' }, .{ .send = msg('t', "\x00\x00") ++ msg('n', "") ++ msg('Z', "I") },
        .{ .read = 'C' }, .{ .read = 'S' }, .{ .send = msg('3', "") ++ msg('Z', "I") },
    }, .{});
    {
        var r = try conn.libpq.describePrepared(c, "s");
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
    }
    {
        var r = try conn.libpq.closePrepared(c, "s");
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
    }
    c.close();
    finishQueries(&f);
    try testing.expect(f.seen[0].done);
    try testing.expectEqual(@as(usize, 4), f.seen[0].reads.load(.monotonic));
}

const x_types_65535: [65535]u32 = @splat(0);
const x_types_65536: [65536]u32 = @splat(0);

test "formats are none or one per value; 65535 parameter types are allowed, 65536 are not (PQ_QUERY_PARAM_MAX_LIMIT)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const parsed = msg('1', "") ++ msg('2', "") ++ msg('n', "") ++ msg('C', "SELECT 0\x00") ++ msg('Z', "I");
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'P' }, .{ .read = 'B' }, .{ .read = 'D' },                           .{ .read = 'E' }, .{ .read = 'S' }, .{ .send = parsed },
        .{ .read = 'P' }, .{ .read = 'B' }, .{ .read = 'D' },                           .{ .read = 'E' }, .{ .read = 'S' }, .{ .send = parsed },
        .{ .read = 'P' }, .{ .read = 'S' }, .{ .send = msg('1', "") ++ msg('Z', "I") },
    }, .{});
    // One format for two values is not what PQexecParams takes; nothing is sent.
    try testing.expectError(error.InvalidArgument, conn.libpq.sendQueryParams(c, "SELECT $1, $2", .{ .values = &.{ "a", "b" }, .formats = &.{.text} }));
    try testing.expectError(error.InvalidArgument, conn.libpq.sendQueryPrepared(c, "s", .{ .values = &.{ "a", "b" }, .formats = &.{.binary} }));
    try testing.expectError(error.TooLarge, conn.libpq.sendQueryParams(c, "SELECT 1", .{ .types = &x_types_65536 }));
    try testing.expectError(error.TooLarge, conn.libpq.sendPrepare(c, "s", "SELECT 1", &x_types_65536));
    // One per value goes.
    try conn.libpq.sendQueryParams(c, "SELECT $1, $2", .{ .values = &.{ "a", "b" }, .formats = &.{ .text, .binary } });
    try expectNext(c, .command_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try conn.libpq.sendQueryParams(c, "SELECT 1", .{ .types = &x_types_65535 });
    try expectNext(c, .command_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    try conn.libpq.sendPrepare(c, "s", "SELECT 1", &x_types_65535);
    try expectNext(c, .command_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    c.close();
    finishQueries(&f);
    try testing.expect(f.seen[0].done);
}

test "pipeline: a sync into an empty queue goes out at once; a flush request while a command runs; no sync during a COPY" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'S' }, .{ .send = msg('Z', "I") },
        .{ .read = 'P' }, .{ .read = 'B' },
        .{ .read = 'D' }, .{ .read = 'E' },
        .{ .read = 'H' }, .{ .send = msg('G', "\x00\x00\x00") },
    }, .{});
    try conn.libpq.enterPipelineMode(c);
    try conn.libpq.pipelineSync(c);
    try expectReads(&f, 1);
    try expectNext(c, .pipeline_sync);
    try conn.libpq.sendQueryParams(c, "COPY t FROM STDIN", .{});
    try conn.libpq.sendFlushRequest(c);
    try c.flush();
    try expectNext(c, .copy_in);
    try testing.expectError(error.CopyInProgress, conn.libpq.sendPipelineSync(c));
    try testing.expectError(error.CopyInProgress, conn.libpq.pipelineSync(c));
    c.close();
    finishQueries(&f);
    try testing.expect(f.seen[0].done);
}

test "a NOTIFY behind a result not yet taken is queued at once (pqParseInput3 takes it in any state)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = one_row ++ msg('A', "\x00\x00\x00\x01ch\x00hi\x00") ++ msg('Z', "I") },
    }, .{});
    try conn.libpq.sendQuery(c, "SELECT 42");
    try expectNext(c, .tuples_ok);
    try testing.expectEqual(@as(usize, 1), c.notifications.items.len - c.notification_head);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    var n = (try c.nextNotification()).?;
    try testing.expectEqualStrings("hi", n.payload);
    n.deinit(testing.allocator);
    c.close();
    finishQueries(&f);
}

test "a message with no payload and one exactly as large as what is buffered count as received" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        // The EmptyQueryResponse (5 bytes) waits behind the first result, alone in the buffer.
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = one_row ++ msg('I', "") },
            .{ .sleep = 300 },
            .{ .send = msg('Z', "I") },
        }, .{});
        try conn.libpq.sendQuery(c, "SELECT 42;");
        try conn.libpq.consumeInput(c, .fromSeconds(2));
        try testing.expectEqual(@as(usize, 5), c.reader().buffered().len);
        const t0 = std.Io.Clock.awake.now(io);
        try conn.libpq.consumeInput(c, null);
        try testing.expect(xSince(io, t0) < 150);
        try expectNext(c, .tuples_ok);
        try testing.expect(!(try conn.libpq.isBusy(c)));
        try expectNext(c, .empty_query);
        try testing.expect((try conn.libpq.getResult(c)) == null);
        c.close();
        finishQueries(&f);
    }
    {
        // A ReadyForQuery that is all there is in the buffer.
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = one_row ++ msg('Z', "I") },
            .{ .sleep = 300 },
            .hangup,
        }, .{});
        try conn.libpq.sendQuery(c, "SELECT 42");
        try conn.libpq.consumeInput(c, .fromSeconds(2));
        const t0 = std.Io.Clock.awake.now(io);
        try conn.libpq.consumeInput(c, null);
        try testing.expect(xSince(io, t0) < 150);
        try expectNext(c, .tuples_ok);
        try testing.expect((try conn.libpq.getResult(c)) == null);
        c.close();
        finishQueries(&f);
    }
}

test "a message as large as the read buffer allows is waited for; one byte more is read in full" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // What fits beside the 5-byte header in the read buffer.
    const room = x_tlsclient.Client.min_buffer_len + (1 << 16) - 5;
    const head = msg('T', rd_one_int);
    const tail = msg('C', "SELECT 1\x00") ++ msg('Z', "I");
    {
        const row = try xDataRow(testing.allocator, room);
        defer testing.allocator.free(row);
        const first = try std.mem.concat(testing.allocator, u8, &.{ head, row[0..2000] });
        defer testing.allocator.free(first);
        const second = try std.mem.concat(testing.allocator, u8, &.{ row[2000..], tail });
        defer testing.allocator.free(second);
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = first },
            .{ .sleep = 300 },
            .{ .send = second },
        }, .{});
        try testing.expectEqual(room + 5, c.reader().buffer.len);
        try conn.libpq.sendQuery(c, "SELECT 1");
        // The message is awaited, not read now: neither consumeInput (once
        // the first part is in) nor isBusy waits for the rest, which comes
        // 300 ms later.
        const t0 = std.Io.Clock.awake.now(io);
        try conn.libpq.consumeInput(c, .fromSeconds(2));
        try testing.expect(try conn.libpq.isBusy(c));
        try testing.expect(xSince(io, t0) < 150);
        while (try conn.libpq.isBusy(c)) try conn.libpq.consumeInput(c, .fromMilliseconds(100));
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(room - 6, r.value(0, 0).?.len);
        try testing.expect((try conn.libpq.getResult(c)) == null);
        c.close();
        finishQueries(&f);
    }
    {
        // It cannot be buffered whole with its header: taken by reading on.
        const row = try xDataRow(testing.allocator, room + 1);
        defer testing.allocator.free(row);
        const all = try std.mem.concat(testing.allocator, u8, &.{ head, row, tail });
        defer testing.allocator.free(all);
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = all } }, .{});
        try conn.libpq.sendQuery(c, "SELECT 1");
        const t0 = std.Io.Clock.awake.now(io);
        while (try conn.libpq.isBusy(c)) {
            try conn.libpq.consumeInput(c, .fromMilliseconds(100));
            if (xSince(io, t0) > 3000) return error.TestStalled;
        }
        var r = (try conn.libpq.getResult(c)).?;
        defer r.deinit();
        try testing.expectEqual(room + 1 - 6, r.value(0, 0).?.len);
        c.close();
        finishQueries(&f);
    }
}

/// Counts the frees of a `Conn` and whether its cancel key was wiped by then.
const XKeyProbe = struct {
    child: std.mem.Allocator,
    key_wiped: ?bool = null,

    fn allocator(p: *XKeyProbe) std.mem.Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *XKeyProbe = @ptrCast(@alignCast(ctx));
        return p.child.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const p: *XKeyProbe = @ptrCast(@alignCast(ctx));
        return p.child.rawResize(memory, a, new_len, ra);
    }
    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const p: *XKeyProbe = @ptrCast(@alignCast(ctx));
        return p.child.rawRemap(memory, a, new_len, ra);
    }
    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const p: *XKeyProbe = @ptrCast(@alignCast(ctx));
        if (memory.len == @sizeOf(conn.Conn)) {
            const key = memory[@offsetOf(conn.Conn, "cancel_key_buf")..][0..4];
            p.key_wiped = std.mem.allEqual(u8, key, 0);
        }
        p.child.rawFree(memory, a, ra);
    }
};

test "close wipes the cancel key before the connection's memory goes back" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var probe: XKeyProbe = .{ .child = testing.allocator };
    const env: Env = .{};
    var buf: [128]u8 = undefined;
    var r = try env.resolve(try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}));
    defer r.deinit();
    var d: conn.Diagnostic = .{};
    const c = try tc.connect(probe.allocator(), io, &r, .{ .env = env.sc.environment("tester") }, &d);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", c.cancelKey());
    c.close();
    f.finish();
    try testing.expectEqual(@as(?bool, true), probe.key_wiped);
}

test "a Unix connection's cancel token holds the socket path (PQcancelCreate keeps raddr)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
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
    try f.startUnix(io, path, &.{
        &.{ .startup, .{ .send = trust_ok } },
        &.{ .cancel_request, .hangup },
    });
    const env: Env = .{};
    var buf: [160]u8 = undefined;
    var r = try env.resolve(try std.fmt.bufPrint(&buf, "host={s} port=6432 sslmode=disable", .{dir}));
    defer r.deinit();
    var d: conn.Diagnostic = .{};
    const options = .{ .env = env.sc.environment("tester") };
    const c = try tc.connect(testing.allocator, io, &r, options, &d);
    const token = c.cancelToken().?;
    c.close();
    try testing.expect(token.peer_ip == null);
    try testing.expectEqualStrings(path, token.unix_buf[0..token.unix_len]);
    // The token alone finds the socket again.
    try tc.cancel(testing.allocator, io, &r, options, &token, &d);
    f.finish();
    try testing.expectEqual(@as(i32, 12345), f.seen[1].cancel_pid);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", f.seen[1].cancel_key[0..f.seen[1].cancel_key_len]);
}

// ── mutation run 2026-11-30, batch B: connecting, TLS, cancel (part Y) ──

fn deadPort(io: std.Io) !u16 {
    const ip = try net.IpAddress.parse("127.0.0.1", 0);
    var l = ip.listen(io, .{ .reuse_address = true }) catch |e| return testkit.loopbackSkip("listen failed ({t})", .{e});
    defer l.deinit(io);
    return l.socket.address.getPort();
}

/// Connects to one server playing `script`; the connect's error, if any, after the server finished.
fn tryScript(io: std.Io, script: []const Step, comptime fmt: []const u8, options: anytype) anyerror!void {
    var f: Fake = undefined;
    const scripts = [_][]const Step{script};
    try f.start(io, &scripts);
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectWith(io, try std.fmt.bufPrint(&buf, fmt, .{f.port()}), &d, options);
    if (got) |c| c.close() else |_| {}
    f.finish();
    _ = try got;
}

/// One backend message with a payload built at run time.
fn dynMsg(gpa: std.mem.Allocator, tag: u8, payload: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, 5 + payload.len);
    out[0] = tag;
    std.mem.writeInt(u32, out[1..5], @intCast(payload.len + 4), .big);
    @memcpy(out[5..], payload);
    return out;
}

test "ssl_max_protocol_version below TLS 1.2: the connect ends and the socket is closed" {
    try expectRefused(&.{&.{ .ssl_request, .{ .send = "S" } }}, "host=127.0.0.1 port={d} sslmode=require ssl_min_protocol_version=TLSv1 ssl_max_protocol_version=TLSv1.1", error.TlsVersionUnsupported);
}

test "the connect's error is the last attempt's: a server starting up, then an unreachable address" {
    // 57P03 alone: a server error (libpq reports that server's text).
    try expectRefused(&.{&.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }}, "host=127.0.0.1 port={d} sslmode=disable", error.ServerError);
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const dead = try deadPort(io);
    var a: Fake = undefined;
    try a.start(io, &.{&.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    // The second host fails last, and its failure is what the connect reports.
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable", .{ a.port(), dead }), &d);
    if (got) |c| c.close() else |_| {}
    a.finish();
    try testing.expectError(error.ConnectionFailed, got);
}

test "ports: a garbage port ends the connect, an out-of-range one skips its host (libpq: error_return / keep_going)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    try testing.expectError(error.InvalidPort, connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port=54x,{d} sslmode=disable", .{b.port()}), &d));
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port=0,{d} sslmode=disable", .{b.port()}), &d);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    c.close();
    b.finish();
    try testing.expectEqual(@as(usize, 1), b.accepted);
}

test "a host that cannot be turned into an address is skipped (libpq: keep_going)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    // A Unix socket directory far too long for sun_path.
    var long: [121]u8 = undefined;
    long[0] = '/';
    @memset(long[1..], 'a');
    var buf: [256]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host={s},127.0.0.1 port={d} sslmode=disable", .{ long, b.port() }), &d);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    c.close();
    b.finish();
}

test "requirepeer is for Unix sockets only: over TCP libpq ignores it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const script = [_]Step{ .startup, .{ .send = trust_ok } };
    try tryScript(threaded.io(), &script, "host=127.0.0.1 port={d} sslmode=disable requirepeer=postgres", .{});
}

test "Unix socket path length: 108 bytes is too long (libpq: >= sizeof sun_path), 107 connects" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rnd: [4]u8 = undefined;
    io.random(&rnd);
    const suffix = "/.s.PGSQL.6432";
    inline for (.{ .{ 108, false }, .{ 107, true } }) |case| {
        var dir_buf: [128]u8 = undefined;
        const prefix = try std.fmt.bufPrint(&dir_buf, "/tmp/pgl-{x}-", .{rnd});
        const dir_len = case[0] - suffix.len;
        @memset(dir_buf[prefix.len..dir_len], 'p');
        const dir = dir_buf[0..dir_len];
        std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |e| return testkit.skip("cannot create {s} ({t})", .{ dir, e });
        defer std.Io.Dir.deleteDirAbsolute(io, dir) catch {};
        var path_buf: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "{s}{s}", .{ dir, suffix });
        try testing.expectEqual(@as(usize, case[0]), path.len);
        defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
        var f: Fake = undefined;
        try f.startUnix(io, path, &.{&.{ .startup, .{ .send = trust_ok } }});
        var buf: [256]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const got = connectTo(io, try std.fmt.bufPrint(&buf, "host={s} port=6432 sslmode=disable", .{dir}), &d);
        if (got) |c| c.close() else |_| {}
        f.finish();
        if (case[1]) {
            _ = try got;
        } else {
            try testing.expectError(error.ConnectionFailed, got);
            try testing.expectEqual(@as(usize, 0), f.seen[0].ssl_requests);
            try testing.expect(!f.seen[0].done);
        }
    }
}

test "a host starting with @ is the abstract namespace" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    var host_buf: [64]u8 = undefined;
    var path_buf: [96]u8 = undefined;
    const host = try std.fmt.bufPrint(&host_buf, "@pgabs-{x}", .{rnd});
    const path = try std.fmt.bufPrint(&path_buf, "\x00pgabs-{x}/.s.PGSQL.6433", .{rnd});
    var f: Fake = undefined;
    try f.startUnix(io, path, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const got = connectTo(io, try std.fmt.bufPrint(&buf, "host={s} port=6433 sslmode=disable", .{host}), &d);
    if (got) |c| c.close() else |_| {}
    f.finish();
    _ = try got;
    try testing.expect(f.seen[0].done);
}

test "a host name is looked up: the addresses found are tried, on an Io with tasks and on one without" {
    var server_threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer server_threaded.deinit();
    // Leak-checked: the lookup task's future is released (a finding of the
    // mutation run fixed: it was cleared before it was awaited).
    var tasks = std.Io.Threaded.init(testing.allocator, .{});
    defer tasks.deinit();
    var plain = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer plain.deinit();
    const one: []const Step = &.{ .startup, .{ .send = trust_ok } };
    var f: Fake = undefined;
    try f.start(server_threaded.io(), &.{ one, one });
    for ([_]std.Io{ tasks.io(), plain.io() }) |io| {
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=localhost port={d} sslmode=disable", .{f.port()}), &d);
        c.close();
    }
    f.finish();
}

test "load_balance_hosts=random shuffles the hosts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const rounds = 14;
    const one: []const Step = &.{ .startup, .{ .send = trust_ok } };
    const scripts: [rounds][]const Step = @splat(one);
    var fakes: [3]Fake = undefined;
    for (&fakes) |*f| try f.start(io, &scripts);
    var seen: [3]bool = @splat(false);
    var buf: [256]u8 = undefined;
    for (0..rounds) |_| {
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1,127.0.0.1 port={d},{d},{d} sslmode=disable load_balance_hosts=random", .{ fakes[0].port(), fakes[1].port(), fakes[2].port() }), &d);
        seen[c.host_index] = true;
        c.close();
    }
    for (&fakes) |*f| f.finish();
    // Always the same host in 14 rounds has a chance of 6e-7.
    var distinct: usize = 0;
    for (seen) |s| distinct += @intFromBool(s);
    try testing.expect(distinct >= 2);
}

test "a reply owed during startup goes out before the next read" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    // The server needs the client's password message before it answers; a
    // client that does not flush it stalls until connect_timeout.
    const script = [_]Step{ .startup, .{ .send = msg('R', "\x00\x00\x00\x03") }, .{ .read = 'p' }, .{ .send = trust_ok } };
    try tryScript(threaded.io(), &script, "host=127.0.0.1 port={d} sslmode=disable password=pw connect_timeout=5", .{});
}

test "startup takes at most 10,000 messages" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const notice = comptime msg('N', "SNOTICE\x00Mx\x00\x00");
    // R, the notices, then S, K and Z: `notices + 4` messages.
    inline for (.{ .{ 9996, true }, .{ 9997, false } }) |case| {
        var all: std.ArrayList(u8) = .empty;
        defer all.deinit(testing.allocator);
        try all.appendSlice(testing.allocator, msg('R', "\x00\x00\x00\x00"));
        for (0..case[0]) |_| try all.appendSlice(testing.allocator, notice);
        try all.appendSlice(testing.allocator, trust_ok[msg('R', "\x00\x00\x00\x00").len..]);
        const script = [_]Step{ .startup, .{ .send = all.items } };
        const got = tryScript(io, &script, "host=127.0.0.1 port={d} sslmode=disable", .{});
        if (case[1]) try got else try testing.expectError(error.ProtocolViolation, got);
    }
}

test "startup message sizes: libpq's limits are inclusive, and after AuthenticationOk only the larger one applies" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const gpa = testing.allocator;
    const ok = comptime msg('R', "\x00\x00\x00\x00");
    const rest = comptime trust_ok[ok.len..];
    {
        // A ParameterStatus of 3000 bytes after AuthenticationOk (above the 2000 of an authentication request).
        const value = try gpa.alloc(u8, 3000);
        defer gpa.free(value);
        @memset(value, 'v');
        const payload = try std.mem.concat(gpa, u8, &.{ "big\x00", value, "\x00" });
        defer gpa.free(payload);
        const big = try dynMsg(gpa, 'S', payload);
        defer gpa.free(big);
        var f: Fake = undefined;
        const all = try std.mem.concat(gpa, u8, &.{ ok, big, rest });
        defer gpa.free(all);
        const steps = [_]Step{ .startup, .{ .send = all } };
        const scripts = [_][]const Step{&steps};
        try f.start(io, &scripts);
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}), &d);
        try testing.expectEqual(@as(usize, 3000), c.parameter("big").?.len);
        c.close();
        f.finish();
    }
    // An authentication request (a SASL list of an unknown mechanism) of 2000 bytes passes, 2001 does not.
    inline for (.{ .{ 2000, error.AuthMethodUnsupported }, .{ 2001, error.ProtocolViolation } }) |case| {
        const name = try gpa.alloc(u8, case[0] - 10);
        defer gpa.free(name);
        @memset(name, 'X');
        const payload = try std.mem.concat(gpa, u8, &.{ "\x00\x00\x00\x0a", name, "\x00\x00" });
        defer gpa.free(payload);
        const m = try dynMsg(gpa, 'R', payload);
        defer gpa.free(m);
        try testing.expectEqual(@as(usize, case[0] + 1), m.len);
        const script = [_]Step{ .startup, .{ .send = m } };
        try testing.expectError(case[1], tryScript(io, &script, "host=127.0.0.1 port={d} sslmode=disable password=pw", .{}));
    }
    // An error before authentication may be 30000 bytes (libpq's MAX_ERRLEN), well above an authentication request.
    inline for (.{ .{ 5000, error.ServerError }, .{ 30000, error.ServerError }, .{ 30001, error.ProtocolViolation } }) |case| {
        const text = try gpa.alloc(u8, case[0] - 4 - 24);
        defer gpa.free(text);
        @memset(text, 'e');
        const payload = try std.mem.concat(gpa, u8, &.{ "SFATAL\x00VFATAL\x00C28000\x00M", text, "\x00\x00" });
        defer gpa.free(payload);
        const m = try dynMsg(gpa, 'E', payload);
        defer gpa.free(m);
        try testing.expectEqual(@as(usize, case[0] + 1), m.len);
        const script = [_]Step{ .startup, .{ .send = m } };
        try testing.expectError(case[1], tryScript(io, &script, "host=127.0.0.1 port={d} sslmode=disable", .{}));
    }
    // A message whose contents do not decode is a protocol violation.
    try expectRefused(&.{&.{ .startup, .{ .send = msg('S', "abc") } }}, "host=127.0.0.1 port={d} sslmode=disable", error.ProtocolViolation);
}

test "require_auth and channel_binding=require refuse a server that skips authentication" {
    try expectRefused(&.{&.{ .startup, .{ .send = trust_ok } }}, "host=127.0.0.1 port={d} sslmode=disable require_auth=scram-sha-256", error.AuthMethodNotAllowed);
    try expectRefused(&.{&.{ .startup, .{ .send = trust_ok } }}, "host=127.0.0.1 port={d} sslmode=disable channel_binding=require", error.ChannelBindingRequired);
    // The same server goes through when nothing is demanded.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const script = [_]Step{ .startup, .{ .send = trust_ok } };
    try tryScript(threaded.io(), &script, "host=127.0.0.1 port={d} sslmode=disable require_auth=none channel_binding=disable", .{});
}

/// A server for what the startup packet itself says: reads it, keeps it, answers `reply`.
const Probe = struct {
    io: std.Io,
    listener: net.Server,
    thread: ?std.Thread = null,
    reply: []const u8,
    startup: [1024]u8 = undefined,
    startup_len: usize = 0,

    fn start(p: *Probe, io: std.Io, reply: []const u8) !void {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        p.* = .{ .io = io, .reply = reply, .listener = ip.listen(io, .{ .reuse_address = true }) catch |e|
            return testkit.loopbackSkip("listen failed ({t})", .{e}) };
        p.thread = try std.Thread.spawn(.{}, run, .{p});
    }

    fn port(p: *const Probe) u16 {
        return p.listener.socket.address.getPort();
    }

    fn run(p: *Probe) void {
        p.serve() catch {};
    }

    fn serve(p: *Probe) !void {
        const s = try p.listener.accept(p.io);
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var r = s.reader(p.io, &rbuf);
        var w = s.writer(p.io, &wbuf);
        const len = try r.interface.takeInt(u32, .big);
        if (len < 8 or len > p.startup.len + 4) return error.BadStartup;
        const body = try r.interface.take(len - 4);
        @memcpy(p.startup[0..body.len], body);
        p.startup_len = body.len;
        try w.interface.writeAll(p.reply);
        try w.interface.flush();
        _ = r.interface.discardRemaining() catch {};
    }

    fn finish(p: *Probe) void {
        p.thread.?.join();
        p.listener.deinit(p.io);
    }

    /// `name=value;` for each parameter of the startup packet.
    fn params(p: *const Probe, buf: []u8) []const u8 {
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, p.startup[4..p.startup_len], 0);
        while (it.next()) |name| {
            if (name.len == 0) break;
            const value = it.next() orelse break;
            const s = std.fmt.bufPrint(buf[n..], "{s}={s};", .{ name, value }) catch break;
            n += s.len;
        }
        return buf[0..n];
    }
};

fn connectEnv(io: std.Io, env: *const Env, info: []const u8) !*conn.Conn {
    var r = try env.resolve(info);
    defer r.deinit();
    var d: conn.Diagnostic = .{};
    return tc.connect(testing.allocator, io, &r, .{ .env = env.sc.environment("tester") }, &d);
}

test "protocol versions: the maximum asked for is sent and kept, the minimum accepts what the server offers" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const env: Env = .{};
    var buf: [128]u8 = undefined;
    {
        // The server takes 3.2.
        var p: Probe = undefined;
        try p.start(io, trust_ok);
        const c = try connectEnv(io, &env, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u max_protocol_version=3.2", .{p.port()}));
        try testing.expectEqual(wire.ProtocolVersion.v3_2, c.protocol);
        c.close();
        p.finish();
        try testing.expectEqualSlices(u8, "\x00\x03\x00\x02", p.startup[0..4]);
    }
    {
        // NegotiateProtocolVersion: only 3.0; the default minimum is 3.0.
        var p: Probe = undefined;
        try p.start(io, msg('v', "\x00\x03\x00\x00\x00\x00\x00\x00") ++ trust_ok);
        const c = try connectEnv(io, &env, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u max_protocol_version=3.2", .{p.port()}));
        try testing.expectEqual(wire.ProtocolVersion.v3_0, c.protocol);
        c.close();
        p.finish();
        try testing.expectEqualSlices(u8, "\x00\x03\x00\x02", p.startup[0..4]);
    }
}

test "the startup packet: libpq's parameters in libpq's order, none of them empty or \"default\"" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var buf: [256]u8 = undefined;
    var out: [256]u8 = undefined;
    {
        // Empty values are not sent; an empty application_name is not replaced by the fallback; "default" is not sent.
        const env: Env = .{ .sc = .{ .vars = &.{ .{ "PGDATESTYLE", "ISO" }, .{ "PGTZ", "DeFault" }, .{ "PGGEQO", "off" } } } };
        var p: Probe = undefined;
        try p.start(io, trust_ok);
        const c = try connectEnv(io, &env, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u dbname=d replication='' options='' application_name='' fallback_application_name=fb client_encoding=''", .{p.port()}));
        c.close();
        p.finish();
        try testing.expectEqualStrings("user=u;database=d;datestyle=ISO;geqo=off;", p.params(&out));
    }
    {
        // The fallback application name is used when there is none.
        const env: Env = .{};
        var p: Probe = undefined;
        try p.start(io, trust_ok);
        const c = try connectEnv(io, &env, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u dbname=d options='-c geqo=off' fallback_application_name=fb client_encoding=UTF8", .{p.port()}));
        c.close();
        p.finish();
        try testing.expectEqualStrings("user=u;database=d;options=-c geqo=off;application_name=fb;client_encoding=UTF8;", p.params(&out));
    }
}

test "target_session_attrs: only one of the two parameters reported means asking, as libpq does" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const show_on = comptime msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x02on") ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
    const primary: []const Step = &.{ .startup, .{ .send = primary_ok } };
    {
        // in_hot_standby alone; the answer says read-only.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = serverOk("off", null) }, .{ .read = 'Q' }, .{ .send = show_on }, .{ .read = 'X' } }}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        // default_transaction_read_only alone.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = serverOk(null, "off") }, .{ .read = 'Q' }, .{ .send = show_on }, .{ .read = 'X' } }}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
}

test "target_session_attrs: the answer to the check query decides as libpq reads it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const show = struct {
        const off = msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x03off") ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
        const null_value = msg('T', rd_text) ++ msg('D', "\x00\x01\xff\xff\xff\xff") ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
        const two_rows = msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x02on") ++ msg('D', "\x00\x01\x00\x00\x00\x02on") ++ msg('C', "SHOW\x00") ++ msg('Z', "I");
        const rows_then_error = msg('T', rd_text) ++ msg('D', "\x00\x01\x00\x00\x00\x02on") ++ msg('E', "SERROR\x00C57014\x00Mcanceled\x00\x00") ++ msg('Z', "I");
        const no_columns = msg('T', "\x00\x00") ++ msg('D', "\x00\x00") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I");
        const failed = msg('E', "SERROR\x00C42883\x00Mno such function\x00\x00") ++ msg('Z', "I");
    };
    const primary: []const Step = &.{ .startup, .{ .send = primary_ok } };
    const standby: []const Step = &.{ .startup, .{ .send = standby_ok } };
    {
        // "off" is a read-write session (libpq: anything but "on"), and it is taken.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.off } }}, &.{}, "read-write");
        try testing.expectEqual(@as(usize, 0), try which);
    }
    {
        // A NULL value is no "on" either (PQgetvalue gives "").
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.null_value } }}, &.{}, "read-write");
        try testing.expectEqual(@as(usize, 0), try which);
    }
    {
        // A failed check query rejects the server, for read-write as for standby.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.failed }, .{ .read = 'X' } }}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        // Two rows are not the one libpq asks for (PQntuples != 1).
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.two_rows }, .{ .read = 'X' } }}, &.{standby}, "read-only");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        // Rows, then an error: the result is not PGRES_TUPLES_OK.
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.rows_then_error }, .{ .read = 'X' } }}, &.{standby}, "read-only");
        try testing.expectEqual(@as(usize, 1), try which);
    }
    {
        // A row without a column does not answer the question (SPEC: a check that does not answer rejects).
        const which, _, _ = try twoServers(io, &.{&.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = show.no_columns }, .{ .read = 'X' } }}, &.{primary}, "read-write");
        try testing.expectEqual(@as(usize, 1), try which);
    }
}

/// `connect` on `gpa`.
fn connectOn(gpa: std.mem.Allocator, io: std.Io, info: []const u8) !*conn.Conn {
    const env: Env = .{};
    var r = try env.resolve(info);
    defer r.deinit();
    var d: conn.Diagnostic = .{};
    return tc.connect(gpa, io, &r, .{ .env = env.sc.environment("tester") }, &d);
}

/// Leak-checked: a failed target check gives everything back (a finding of
/// the mutation run fixed: the socket and the query machine's buffers were
/// left behind).
fn connectUnchecked(io: std.Io, info: []const u8) !*conn.Conn {
    return connectOn(testing.allocator, io, info);
}

/// An allocator that notes whether a buffer of `needle`'s length was freed
/// (`Allocator.free` poisons the contents first, so only the length tells).
const FreeSpy = struct {
    backing: std.mem.Allocator,
    needle: []const u8,
    freed: bool = false,

    fn allocator(s: *FreeSpy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *FreeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *FreeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawResize(memory, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const s: *FreeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawRemap(memory, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *FreeSpy = @ptrCast(@alignCast(ctx));
        if (memory.len == s.needle.len) s.freed = true;
        s.backing.rawFree(memory, a, ra);
    }
};

test "target_session_attrs: a connection lost during the check query fails the connect, it does not move on" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { name: []const u8, script: []const Step };
    for ([_]Case{
        // SPEC: "a connection lost during it fails the connect".
        .{ .name = "hangup", .script = &.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .hangup } },
        // The same with a parameter kept from startup: it must be given back
        // (leak-checked), as the attempt ends through `fail`.
        .{ .name = "hangup, a parameter kept", .script = &.{ .startup, .{ .send = trust_ok }, .{ .read = 'Q' }, .hangup } },
        // A reply out of protocol: a lost connection to the check, not an allocation failure.
        .{ .name = "out of protocol", .script = &.{ .startup, .{ .send = silent_ok }, .{ .read = 'Q' }, .{ .send = msg('D', "\x00\x01\x00\x00\x00\x011") }, .hangup } },
    }) |case| {
        var a: Fake = undefined;
        const a_scripts = [_][]const Step{case.script};
        try a.start(io, &a_scripts);
        // The second host would be a primary: a connect that moved on would take it.
        var b: Fake = undefined;
        const b_scripts = [_][]const Step{&.{ .startup, .{ .send = primary_ok } }};
        try b.start(io, &b_scripts);
        var buf: [192]u8 = undefined;
        const got = connectUnchecked(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable target_session_attrs=read-write", .{ a.port(), b.port() }));
        if (got) |c| c.close() else |_| {}
        a.finish();
        b.finish();
        testing.expectError(error.ConnectionLost, got) catch |e| {
            std.debug.print("case {s}\n", .{case.name});
            return e;
        };
    }
}

test "connect_timeout during the target check: the attempt's connection and parameters are given up" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // trust_ok keeps a parameter and reports neither of the two the check needs: SHOW is asked and never answered.
    var a: Fake = undefined;
    try a.start(io, &.{&.{ .startup, .{ .send = trust_ok }, .{ .read = 'Q' } }});
    var buf: [192]u8 = undefined;
    var spy: FreeSpy = .{ .backing = testing.allocator, .needle = "server_version" };
    const got = connectOn(spy.allocator(), io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable target_session_attrs=read-write connect_timeout=1", .{a.port()}));
    if (got) |c| c.close() else |_| {}
    a.finish();
    try testing.expectError(error.ConnectionFailed, got);
    // The parameters the attempt had kept were given back.
    try testing.expect(spy.freed);
}

test "a connect canceled by its caller returns Canceled without waiting for the server" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    try f.start(io, &.{&.{.startup}});
    var buf: [192]u8 = undefined;
    const env: Env = .{};
    var r = try env.resolve(try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable connect_timeout=30", .{f.port()}));
    defer r.deinit();
    var cfg = try tc.of(testing.allocator, &r, .{ .env = env.sc.environment("tester") });
    defer cfg.deinit();
    const Job = struct {
        fn run(io_: std.Io, c: *const conn.Config) conn.Error!*conn.Conn {
            return conn.connect(testing.allocator, io_, c, null);
        }
    };
    var fut = try io.concurrent(Job.run, .{ io, &cfg });
    try io.sleep(.fromMilliseconds(200), .awake);
    const res = fut.cancel(io);
    f.finish();
    try testing.expectError(error.Canceled, res);
}

test "options on the connection: error verbosity, and at least one pending NOTIFY kept" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = syntax_error ++ msg('Z', "I") },
        }, .{ .verbosity = .terse });
        var r = try conn.libpq.exec(c, "SELECT 1 FRM t");
        defer r.deinit();
        try testing.expectEqualStrings("ERROR:  syntax error at or near \"FRM\" at character 10\n", r.error_message);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{
            .{ .read = 'Q' },
            .{ .send = msg('A', "\x00\x00\x00\x01ch\x00pl\x00") ++ one_row ++ msg('Z', "I") },
        }, .{ .max_pending_notifications = 0 });
        var r = try conn.libpq.exec(c, "SELECT 1");
        r.deinit();
        try testing.expectEqual(@as(u64, 0), c.notifications_dropped);
        var n = (try c.nextNotification()).?;
        try testing.expectEqualStrings("pl", n.payload);
        n.deinit(testing.allocator);
        c.close();
        finishQueries(&f);
    }
}

test "cancel refuses a token that does not fit the configuration" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const env: Env = .{};
    var res = try env.resolve("host=127.0.0.1 port=1 sslmode=disable");
    defer res.deinit();
    var tok: conn.CancelToken = .{ .host_index = 1, .pid = 1, .key_len = 4, .peer_ip = null };
    tok.key_buf[0..4].* = .{ 1, 2, 3, 4 };
    // One host: index 1 is one past the end.
    try testing.expectError(error.InvalidCancelToken, tc.cancel(testing.allocator, io, &res, .{}, &tok, null));
    tok.host_index = 0;
    tok.unix_len = net.UnixAddress.max_len + 2;
    try testing.expectError(error.InvalidCancelToken, tc.cancel(testing.allocator, io, &res, .{}, &tok, null));
}

test "before the server reports client_encoding the error cursor counts bytes, as libpq starts at SQL_ASCII" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    // trust_ok reports no client_encoding.
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('E', "SERROR\x00Mbad\x00P3\x00\x00") ++ msg('Z', "I") },
    }, .{});
    var r = try conn.libpq.exec(c, "\xc3\xa9\nx");
    defer r.deinit();
    // By byte, character 3 is the line break: the cursor stays on line 1.
    try testing.expectEqualStrings("ERROR:  bad\nLINE 1: \xc3\xa9\n          ^\n", r.error_message);
    c.close();
    finishQueries(&f);
}

test "a connection lost during a COPY ends the COPY's results with the lost-connection result" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('H', "\x00\x00\x00") },
        .hangup,
    }, .{});
    try conn.libpq.sendQuery(c, "COPY t TO STDOUT");
    try expectNext(c, .copy_out);
    // The end of the stream is seen; libpq's getCopyResult then answers the
    // lost connection's error, not another COPY result.
    try conn.libpq.consumeInput(c, .fromSeconds(2));
    while (!c.broken) try conn.libpq.consumeInput(c, .fromSeconds(2));
    var r = (try conn.libpq.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqual(Status.fatal_error, r.status);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    c.close();
    finishQueries(&f);
}

test "after a protocol violation nothing more is parsed from the stream" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    // A DataRow without a description, then a NOTIFY in the same packet.
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('D', "\x00\x01\x00\x00\x00\x011") ++ msg('A', "\x00\x00\x00\x01ch\x00after\x00") },
    }, .{});
    try testing.expectError(error.ProtocolViolation, conn.libpq.exec(c, "SELECT 1"));
    try testing.expect(c.broken);
    // The stream is out of step: what follows is not read as messages.
    try testing.expect((try c.nextNotification()) == null);
    c.close();
    finishQueries(&f);
}

// ── the streamed query API (Conn.query / exec / simpleQuery) ────────────────

const col_int = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
const col_text = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
/// Two columns, `id` int4 and `name` text.
const rd_id_name = "\x00\x02" ++ "id\x00" ++ col_int ++ "name\x00" ++ col_text;
const row_1_ann = msg('D', "\x00\x02\x00\x00\x00\x011\x00\x00\x00\x03ann");
const row_2_null = msg('D', "\x00\x02\x00\x00\x00\x012\xff\xff\xff\xff");
/// ParseComplete, BindComplete: the extended protocol's acknowledgements.
const parsed_bound = msg('1', "") ++ msg('2', "");
/// What `query` sends: Parse, Bind, Describe, Execute, Sync.
const extended_reads = [_]Step{ .{ .read = 'P' }, .{ .read = 'B' }, .{ .read = 'D' }, .{ .read = 'E' }, .{ .read = 'S' } };

fn startThreaded() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

test "query streams rows borrowed from the read buffer; the tag at the end" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ msg('Z', "I") },
    }), .{});
    {
        var rows = try c.query("SELECT id, name FROM t WHERE id < $1", .{ .values = &.{"3"} });
        defer rows.deinit();
        try testing.expectEqual(@as(usize, 2), rows.columns().len);
        try testing.expectEqualStrings("id", rows.columns()[0].name);
        try testing.expectEqualStrings("name", rows.columns()[1].name);
        try testing.expectEqual(@as(u32, 25), rows.columns()[1].type_oid);
        const r1 = (try rows.next()).?;
        try testing.expectEqualStrings("1", r1.get(0).?);
        try testing.expectEqualStrings("ann", r1.get(1).?);
        try testing.expectEqual(@as(?[]const u8, null), r1.get(2));
        const r2 = (try rows.next()).?;
        try testing.expectEqualStrings("2", r2.get(0).?);
        try testing.expect(r2.isNull(1));
        try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
        try testing.expectEqualStrings("SELECT 2", rows.complete().?.tag());
        try testing.expectEqual(@as(?u64, 2), rows.complete().?.rowsAffected());
        // Past the end: null again.
        try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 5), f.seen[0].reads.load(.monotonic));
}

const pg_query = struct {
    const Row = conn.Row;
};

test "exec: a command without rows gives its Complete; columns are empty" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 3\x00") ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "CREATE TABLE\x00") ++ msg('Z', "I") },
    }), .{});
    const done = try c.exec("INSERT INTO t SELECT generate_series(1, 3)", .{});
    try testing.expectEqualStrings("INSERT 0 3", done.tag());
    try testing.expectEqual(@as(?u64, 3), done.rowsAffected());
    try testing.expectEqual(@as(u32, 0), done.oid());
    var rows = try c.query("CREATE TABLE u ()", .{});
    try testing.expectEqual(@as(usize, 0), rows.columns().len);
    try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
    try testing.expectEqual(@as(?u64, null), rows.complete().?.rowsAffected());
    rows.deinit();
    c.close();
    finishQueries(&f);
}

test "a server error: error.ServerError with the typed error; the connection goes on" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        // Refused at Parse: the server skips to the Sync.
        .{ .send = msg('E', "SERROR\x00VERROR\x00C42601\x00Msyntax error at or near \"FRM\"\x00P10\x00\x00") ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        // Failed after a row was sent.
        .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I") },
    }), .{});
    try testing.expectError(error.ServerError, c.query("SELECT 1 FRM t", .{}));
    {
        const se = c.serverError().?;
        try testing.expectEqualStrings("42601", &se.sqlstate.code);
        try testing.expectEqual(@as(?u32, 10), se.position());
        // The statement an error position refers to is kept with it.
        try testing.expectEqualStrings("SELECT 1 FRM t", se.query.?);
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try se.write(testing.allocator, &out.writer, .{});
        try testing.expectEqualStrings("ERROR:  syntax error at or near \"FRM\"\nLINE 1: SELECT 1 FRM t\n                 ^\n", out.written());
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    {
        var rows = try c.query("SELECT id, 1/0 FROM t", .{});
        defer rows.deinit();
        _ = (try rows.next()).?;
        try testing.expectError(error.ServerError, rows.next());
        try testing.expectEqualStrings("22012", &c.serverError().?.sqlstate.code);
        try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
        try testing.expectEqual(@as(?@import("query.zig").Complete, null), rows.complete());
    }
    // Usable, and the previous error is gone with the next call.
    _ = try c.exec("SET x = 1", .{});
    try testing.expectEqual(@as(?*const @import("server_error.zig").ServerError, null), c.serverError());
    try testing.expect(!c.broken);
    c.close();
    finishQueries(&f);
}

test "a new call drains open rows first (D3); the drained rows say RowsClosed" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I") },
    }), .{});
    var rows = try c.query("SELECT id, name FROM t", .{});
    _ = (try rows.next()).?;
    const done = try c.exec("SET x = 1", .{});
    try testing.expectEqualStrings("SET", done.tag());
    try testing.expectError(error.RowsClosed, rows.next());
    rows.deinit(); // drains nothing more
    c.close();
    finishQueries(&f);
}

test "collect materialises the rest into a result; notices and NOTIFY between rows" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var notices: Notices = .{};
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ msg('N', "SWARNING\x00C01000\x00Mcareful\x00\x00") ++
            msg('A', "\x00\x00\x30\x39ch\x00hi\x00") ++ msg('S', "TimeZone\x00UTC\x00") ++ row_2_null ++ msg('C', "SELECT 2\x00") ++ msg('Z', "I") },
    }), .{ .notice_handler = conn.NoticeHandler{ .ctx = &notices, .handle = Notices.handle } });
    var rows = try c.query("SELECT id, name FROM t", .{});
    var r = try rows.collect(testing.allocator);
    defer r.deinit();
    rows.deinit();
    try testing.expectEqual(@import("query.zig").Status.tuples_ok, r.status);
    try testing.expectEqual(@as(usize, 2), r.ntuples);
    try testing.expectEqualStrings("name", r.fields[1].name);
    try testing.expectEqualStrings("ann", r.value(0, 1).?);
    try testing.expect(r.isNull(1, 1));
    try testing.expectEqualStrings("SELECT 2", r.command_status);
    try testing.expectEqual(@as(usize, 1), notices.count);
    try testing.expectEqualStrings("UTC", c.parameter("TimeZone").?);
    var n = (try c.nextNotification()).?;
    defer n.deinit(testing.allocator);
    try testing.expectEqualStrings("hi", n.payload);
    c.close();
    finishQueries(&f);
}

test "simpleQuery: one Rows per statement; an empty query; an error stops the rest" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('T', rd_id_name) ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ msg('C', "INSERT 0 1\x00") ++
            msg('T', rd_id_name) ++ row_2_null ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T") },
        .{ .read = 'Q' },
        .{ .send = msg('I', "") ++ msg('Z', "I") },
        .{ .read = 'Q' },
        .{ .send = msg('C', "UPDATE 2\x00") ++ msg('E', "SERROR\x00VERROR\x00C23505\x00Mduplicate\x00\x00") ++ msg('Z', "I") },
    }, .{});
    {
        var res = try c.simpleQuery("SELECT 1, 'ann'; INSERT INTO t VALUES (2); SELECT 2, NULL", .{});
        defer res.deinit();
        const a = (try res.next()).?;
        try testing.expectEqualStrings("ann", (try a.next()).?.get(1).?);
        try testing.expectEqual(@as(?pg_query.Row, null), try a.next());
        try testing.expectEqualStrings("SELECT 1", a.complete().?.tag());
        const b = (try res.next()).?;
        try testing.expectEqual(@as(usize, 0), b.columns().len);
        try testing.expectEqualStrings("INSERT 0 1", b.complete().?.tag());
        // The third one's rows are left unread: the end of the command
        // skips them.
        const third = (try res.next()).?;
        try testing.expectEqual(@as(usize, 2), third.columns().len);
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    }
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    {
        var res = try c.simpleQuery("", .{});
        defer res.deinit();
        const e = (try res.next()).?;
        try testing.expectEqualStrings("", e.complete().?.tag());
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    }
    {
        var res = try c.simpleQuery("UPDATE t SET a = 1; INSERT INTO t VALUES (1)", .{});
        defer res.deinit();
        try testing.expectEqualStrings("UPDATE 2", (try res.next()).?.complete().?.tag());
        try testing.expectError(error.ServerError, res.next());
        try testing.expectEqualStrings("23505", &c.serverError().?.sqlstate.code);
        try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    }
    try testing.expect(!c.broken);
    c.close();
    finishQueries(&f);
}

test "query: a row of the wrong width breaks the connection; a COPY is left (copyIn / copyOut carry them)" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
            .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ msg('D', "\x00\x01\x00\x00\x00\x011") ++ msg('C', "SELECT 1\x00") ++ msg('Z', "I") },
        }), .{});
        var rows = try c.query("SELECT id, name FROM t", .{});
        try testing.expectError(error.ProtocolViolation, rows.next());
        rows.deinit();
        try testing.expect(c.broken);
        try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
            .{ .send = parsed_bound ++ msg('H', "\x00\x00\x00") ++ msg('d', "1\n") ++ msg('c', "") ++ msg('C', "COPY 1\x00") ++ msg('Z', "I") },
        }), .{});
        // The COPY's data is dropped and the command read to its end.
        try testing.expectError(error.CopyNotSupported, c.query("COPY t TO STDOUT", .{}));
        try testing.expect(!c.broken);
        c.close();
        finishQueries(&f);
    }
}

test "query: the connection lost under the rows; refusals send nothing" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann },
        .hangup,
    }), .{});
    try testing.expectError(error.EmbeddedNul, c.query("SELECT \x00", .{}));
    try testing.expectError(error.InvalidArgument, c.query("SELECT $1, $2", .{ .values = &.{ "1", "2", "3" }, .formats = &.{ .text, .binary } }));
    var rows = try c.query("SELECT id, name FROM t", .{ .values = &.{ "1", "2" }, .formats = &.{.binary}, .result_formats = &.{ .text, .binary } });
    _ = (try rows.next()).?;
    try testing.expectError(error.ConnectionLost, rows.next());
    rows.deinit();
    try testing.expect(c.broken);
    try testing.expectEqual(conn.TransactionStatus.unknown, c.transactionStatus());
    c.close();
    finishQueries(&f);
    // Only the one query reached the server.
    try testing.expectEqual(@as(usize, 5), f.seen[0].reads.load(.monotonic));
}

test "while rows are open, nextNotification takes a NOTIFY but leaves rows, columns and errors to the cursor" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &.{
        .{ .read = 'Q' },
        .{ .send = msg('T', rd_id_name) ++ row_1_ann ++ msg('A', "\x00\x00\x30\x39ch\x00x\x00") ++ row_2_null ++ msg('C', "SELECT 2\x00") ++
            msg('T', rd_id_name) ++ msg('E', "SERROR\x00VERROR\x00C22012\x00Mdivision by zero\x00\x00") ++ msg('Z', "I") },
    }, .{});
    var res = try c.simpleQuery("SELECT 1; SELECT 1/0", .{});
    const rows = (try res.next()).?;
    _ = (try rows.next()).?;
    // Wait for the whole reply to be buffered, then let the notification
    // read take what it may.
    var n: ?conn.Notification = null;
    while (n == null) n = try c.nextNotification();
    n.?.deinit(testing.allocator);
    try testing.expectEqual(@as(?conn.Notification, null), try c.nextNotification());
    try testing.expectEqualStrings("2", (try rows.next()).?.get(0).?);
    try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
    const second = (try res.next()).?;
    try testing.expectEqual(@as(usize, 2), second.columns().len);
    try testing.expectError(error.ServerError, second.next());
    try testing.expectEqualStrings("22012", &c.serverError().?.sqlstate.code);
    try testing.expectEqual(@as(?*conn.Rows, null), try res.next());
    res.deinit();
    c.close();
    finishQueries(&f);
}

// ── batches ──────────────────────────────────────────────────────────────────

/// What `Batch.query` sends: Parse, Bind, Describe, Execute (no Sync).
const batch_reads = [_]Step{ .{ .read = 'P' }, .{ .read = 'B' }, .{ .read = 'D' }, .{ .read = 'E' } };

test "batch: queries queued, one sync point, outcomes in order" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(batch_reads ++ batch_reads ++ batch_reads ++ [_]Step{
        .{ .read = 'S' },
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++
            parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ row_2_null ++ msg('C', "SELECT 2\x00") ++
            parsed_bound ++ msg('T', rd_id_name) ++ row_1_ann ++ msg('C', "SELECT 1\x00") ++ msg('Z', "T") },
    }), .{});
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES ($1, $2)", .{ .values = &.{ "1", "ann" } });
        try b.query("SELECT id, name FROM t", .{});
        try b.query("SELECT id, name FROM t LIMIT 1", .{});
        try b.sync();
        const one = (try b.next()).?;
        try testing.expectEqualStrings("INSERT 0 1", one.complete.tag());
        const two = (try b.next()).?;
        try testing.expectEqualStrings("ann", (try two.rows.next()).?.get(1).?);
        try testing.expect((try two.rows.next()).?.isNull(1));
        try testing.expectEqual(@as(?conn.Row, null), try two.rows.next());
        try testing.expectEqualStrings("SELECT 2", two.rows.complete().?.tag());
        // The third result set is not read: the next item skips it.
        try testing.expect((try b.next()).? == .rows);
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    try testing.expectEqual(conn.TransactionStatus.in_transaction, c.transactionStatus());
    c.close();
    finishQueries(&f);
}

test "batch: an error aborts the rest up to the sync point; the next segment runs" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(batch_reads ++ batch_reads ++ batch_reads ++ [_]Step{.{ .read = 'S' }} ++ batch_reads ++ [_]Step{
        .{ .read = 'S' },
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++
            msg('E', "SERROR\x00VERROR\x00C23505\x00Mduplicate key\x00\x00") ++ msg('Z', "I") ++
            parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I") },
    }), .{});
    {
        var b = try c.batch(.{});
        defer b.deinit();
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("INSERT INTO t VALUES (1)", .{});
        try b.query("INSERT INTO t VALUES (2)", .{});
        try b.sync();
        try b.query("SET x = 1", .{});
        try b.sync();
        try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
        const err = (try b.next()).?;
        try testing.expectEqualStrings("23505", &err.server_error.sqlstate.code);
        try testing.expect(c.serverError() == err.server_error);
        try testing.expect((try b.next()).? == .aborted);
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqualStrings("SET", (try b.next()).?.complete.tag());
        try testing.expect((try b.next()).? == .sync);
        try testing.expectEqual(@as(?conn.Item, null), try b.next());
    }
    try testing.expect(!c.broken);
    c.close();
    finishQueries(&f);
}

test "batch: results without a sync come by a Flush request; deinit syncs what is left" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(batch_reads ++ [_]Step{
        .{ .read = 'H' },
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") },
    } ++ batch_reads ++ [_]Step{
        .{ .read = 'S' },
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "INSERT 0 1\x00") ++ msg('Z', "T") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('n', "") ++ msg('C', "COMMIT\x00") ++ msg('Z', "I") },
    }), .{});
    var b = try c.batch(.{});
    try b.query("INSERT INTO t VALUES (1)", .{});
    try testing.expectEqualStrings("INSERT 0 1", (try b.next()).?.complete.tag());
    try b.query("INSERT INTO t VALUES (2)", .{});
    // A new call drains the batch (D3): the second insert gets its sync.
    try testing.expectEqualStrings("COMMIT", (try c.exec("COMMIT", .{})).tag());
    try testing.expectError(error.RowsClosed, b.next());
    try testing.expectError(error.RowsClosed, b.query("SELECT 1", .{}));
    b.deinit();
    c.close();
    finishQueries(&f);
    try testing.expectEqual(@as(usize, 15), f.seen[0].reads.load(.monotonic));
}

// ── canceled and timed-out calls ─────────────────────────────────────────────

/// Dials the n-th connection to `ports[min(n, last)]` on loopback, whatever
/// address was asked: the cancel request a canceled call sends goes to a
/// second scripted server (one server plays one connection at a time).
const RouteDialer = struct {
    ports: []const u16,
    n: usize = 0,
    socks: [8]Sock = undefined,

    const Sock = struct { stream: net.Stream, r: net.Stream.Reader, w: net.Stream.Writer };
    const vtable: conn.Transport.VTable = .{ .close = close, .readCanceled = readCanceled };

    fn dialer(d: *RouteDialer) conn.Dialer {
        return .{ .ctx = d, .dial = dial };
    }

    fn dial(ctx: ?*anyopaque, io: std.Io, target: conn.DialTarget, rbuf: []u8, wbuf: []u8) conn.DialError!conn.Transport {
        _ = target;
        const d: *RouteDialer = @ptrCast(@alignCast(ctx.?));
        const i = d.n;
        d.n += 1;
        const ip = net.IpAddress.parse("127.0.0.1", d.ports[@min(i, d.ports.len - 1)]) catch unreachable;
        const stream = ip.connect(io, .{ .mode = .stream }) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => return error.ConnectFailed,
        };
        const s = &d.socks[i];
        s.* = .{ .stream = stream, .r = stream.reader(io, rbuf), .w = stream.writer(io, wbuf) };
        return .{ .reader = &s.r.interface, .writer = &s.w.interface, .ctx = s, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: std.Io) void {
        const s: *Sock = @ptrCast(@alignCast(ctx.?));
        s.stream.close(io);
    }

    fn readCanceled(ctx: ?*anyopaque) bool {
        const s: *Sock = @ptrCast(@alignCast(ctx.?));
        return if (s.r.err) |e| e == error.Canceled else false;
    }
};

const canceled_reply = msg('E', "SERROR\x00VERROR\x00C57014\x00Mcanceling statement due to user request\x00\x00") ++ msg('Z', "I");
const set_reply = parsed_bound ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I");

const SleepJob = struct {
    fn exec(c: *conn.Conn, timeout: ?std.Io.Duration) conn.CallError!@import("query.zig").Complete {
        return c.exec("SELECT pg_sleep(60)", .{ .timeout = timeout });
    }
};

test "a canceled task cancels the statement at the server, reads the answer, and keeps the connection" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++
        [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } } ++ extended_reads ++ [_]Step{.{ .send = set_reply }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    var fut = try io.concurrent(SleepJob.exec, .{ c, null });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
    // The server's answer to the cancel was read: the connection goes on.
    try testing.expectEqualStrings("57014", &c.serverError().?.sqlstate.code);
    try testing.expect(!c.broken);
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    c.close();
    a.finish();
    b.finish();
    try testing.expectEqual(@as(i32, 12345), b.seen[0].cancel_pid);
    try testing.expectEqualSlices(u8, "\x01\x02\x03\x04", b.seen[0].cancel_key[0..b.seen[0].cancel_key_len]);
}

test "a call's timeout cancels the statement and fails with Timeout; the connection goes on" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++
        [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } } ++ extended_reads ++ [_]Step{.{ .send = set_reply }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    try testing.expectError(error.Timeout, SleepJob.exec(c, .fromMilliseconds(150)));
    try testing.expect(!c.broken);
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    c.close();
    a.finish();
    b.finish();
    try testing.expectEqual(@as(i32, 12345), b.seen[0].cancel_pid);
}

test "a server that does not answer the cancel in time: Timeout, and the connection is closed" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++ [_]Step{.{ .sleep = 800 }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer(), .cancel_drain_timeout = std.Io.Duration.fromMilliseconds(100) });
    try testing.expectError(error.Timeout, SleepJob.exec(c, .fromMilliseconds(100)));
    try testing.expect(c.broken);
    try testing.expectError(error.ConnectionBroken, c.exec("SET x = 1", .{}));
    c.close();
    a.finish();
    b.finish();
}

test "simpleQuery's and batch's timeouts cancel the command as query's does" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok }, .{ .read = 'Q' }, .{ .sleep = 400 }, .{ .send = canceled_reply } } ++
        extended_reads ++ [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } } ++
        extended_reads ++ [_]Step{.{ .send = set_reply }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    const cancel_script = [_]Step{ .cancel_request, .hangup };
    try b.start(io, &.{ &cancel_script, &cancel_script });
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    {
        var res = try c.simpleQuery("SELECT pg_sleep(60)", .{ .timeout = .fromMilliseconds(150) });
        defer res.deinit();
        try testing.expectError(error.Timeout, res.next());
    }
    {
        var bt = try c.batch(.{ .timeout = .fromMilliseconds(150) });
        defer bt.deinit();
        try bt.query("SELECT pg_sleep(60)", .{});
        try bt.sync();
        try testing.expectError(error.Timeout, bt.next());
    }
    try testing.expect(!c.broken);
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    c.close();
    a.finish();
    b.finish();
}

test "query API: columns, rows and an error larger than the read buffer are read whole and freed" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    const n = 100_000;
    const big: [n]u8 = @splat('x');
    const be32 = struct {
        fn of(comptime v: u32) [4]u8 {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, v, .big);
            return b;
        }
    }.of;
    const col_fields = "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
    const big_t_head = "T" ++ be32(4 + 2 + n + 1 + col_fields.len) ++ "\x00\x01";
    const big_d_head = "D" ++ be32(4 + 2 + 4 + n) ++ "\x00\x01" ++ be32(n);
    const wide_d_head = "D" ++ be32(4 + 2 + 4 + n + 4) ++ "\x00\x02" ++ be32(n);
    const err_head = "SERROR\x00VERROR\x00C22000\x00M";
    const big_e_head = "E" ++ be32(4 + err_head.len + n + 2) ++ err_head;
    var f: Fake = undefined;
    const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ big_t_head },
        .{ .send = &big },
        .{ .send = "\x00" ++ col_fields ++ big_d_head },
        .{ .send = &big },
        .{ .send = big_d_head },
        .{ .send = &big },
        .{ .send = msg('C', "SELECT 2\x00") ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ big_e_head },
        .{ .send = &big },
        .{ .send = "\x00\x00" ++ msg('Z', "I") },
    } ++ extended_reads ++ [_]Step{
        .{ .send = parsed_bound ++ msg('T', rd_one_int) ++ wide_d_head },
        .{ .send = &big },
        .{ .send = "\xff\xff\xff\xff" },
    }), .{});
    {
        var rows = try c.query("SELECT big", .{});
        defer rows.deinit();
        try testing.expectEqual(@as(usize, n), rows.columns()[0].name.len);
        try testing.expectEqual(@as(usize, n), (try rows.next()).?.get(0).?.len);
        try testing.expectEqual(@as(usize, n), (try rows.next()).?.get(0).?.len);
        try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
        try testing.expectEqualStrings("SELECT 2", rows.complete().?.tag());
    }
    try testing.expectError(error.ServerError, c.query("SELECT big_error()", .{}));
    try testing.expectEqual(@as(usize, n), c.serverError().?.messageText().len);
    {
        var rows = try c.query("SELECT n", .{});
        defer rows.deinit();
        try testing.expectError(error.ProtocolViolation, rows.next());
    }
    try testing.expect(c.broken);
    c.close();
    finishQueries(&f);
}

const RecancelJob = struct {
    fn run(c: *conn.Conn, io: std.Io, later: *?anyerror) conn.CallError!void {
        const r = c.exec("SELECT pg_sleep(60)", .{});
        later.* = if (io.sleep(.fromSeconds(3), .awake)) |_| null else |e| e;
        _ = try r;
    }
};

test "a canceled call re-arms the task's cancellation: its next wait is canceled too" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++
        [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } };
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    var later: ?anyerror = null;
    var fut = try io.concurrent(RecancelJob.run, .{ c, io, &later });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
    try testing.expectEqual(@as(?anyerror, error.Canceled), later);
    try testing.expect(!c.broken);
    c.close();
    a.finish();
    b.finish();
}

test "query API: a message over the limit and a malformed header break the connection with their own errors" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
            .{ .send = parsed_bound ++ msg('T', rd_one_int) ++ "D\x00\x00\x10\x00\x00\x01\x00\x00\x0f\xf6" },
        }), .{ .max_message_len = 1000 });
        var rows = try c.query("SELECT n", .{});
        try testing.expectError(error.MessageTooLarge, rows.next());
        rows.deinit();
        try testing.expect(c.broken);
        c.close();
        finishQueries(&f);
    }
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
            .{ .send = parsed_bound ++ msg('T', rd_one_int) ++ "D\x00\x00\x00\x02" },
        }), .{});
        var rows = try c.query("SELECT n", .{});
        try testing.expectError(error.ProtocolViolation, rows.next());
        rows.deinit();
        try testing.expect(c.broken);
        try testing.expectError(error.ConnectionBroken, c.exec("SELECT 1", .{}));
        c.close();
        finishQueries(&f);
    }
}

const TimedJob = struct {
    fn exec(c: *conn.Conn) conn.CallError!@import("query.zig").Complete {
        return c.exec("SELECT pg_sleep(60)", .{ .timeout = .fromSeconds(10) });
    }
};

test "a canceled task whose call has a timeout: Canceled, not Timeout" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++
        [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } };
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    var fut = try io.concurrent(TimedJob.exec, .{c});
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
    try testing.expect(!c.broken);
    c.close();
    a.finish();
    b.finish();
}

test "a drain bound beyond a year is bounded to one, not an overflow" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++ extended_reads ++
        [_]Step{ .{ .sleep = 400 }, .{ .send = parsed_bound ++ canceled_reply } };
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer(), .cancel_drain_timeout = std.Io.Duration.max });
    try testing.expectError(error.Timeout, SleepJob.exec(c, .fromMilliseconds(150)));
    try testing.expect(!c.broken);
    c.close();
    a.finish();
    b.finish();
}

test "under a call's timeout, a message larger than the read buffer is read as it arrives; one that fits is waited for" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    const room = x_tlsclient.Client.min_buffer_len + (1 << 16) - 5;
    const head = parsed_bound ++ msg('T', rd_one_int);
    const tail = msg('C', "SELECT 1\x00") ++ msg('Z', "I");
    inline for (.{ room, room + 1 }) |len| {
        const row = try xDataRow(testing.allocator, len);
        defer testing.allocator.free(row);
        const first = try std.mem.concat(testing.allocator, u8, &.{ head, row[0..2000] });
        defer testing.allocator.free(first);
        const second = try std.mem.concat(testing.allocator, u8, &.{ row[2000..], tail });
        defer testing.allocator.free(second);
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &(extended_reads ++ [_]Step{
            .{ .send = first },
            .{ .sleep = 300 },
            .{ .send = second },
        }), .{});
        {
            var rows = try c.query("SELECT repeat('x', n)", .{ .timeout = .fromSeconds(5) });
            defer rows.deinit();
            try testing.expectEqual(@as(usize, len - 6), (try rows.next()).?.get(0).?.len);
            try testing.expectEqual(@as(?pg_query.Row, null), try rows.next());
        }
        c.close();
        finishQueries(&f);
    }
}

test "connect_timeout: what the timed-out server said is not kept for the next one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    try a.start(io, &.{&.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x00") ++ msg('S', "application_name\x00from_a\x00") }, .{ .sleep = 2000 } }});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
    var buf: [192]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1,127.0.0.1 port={d},{d} sslmode=disable connect_timeout=1", .{ a.port(), b.port() }), &d);
    try testing.expectEqual(@as(usize, 1), c.host_index);
    try testing.expectEqual(@as(?[]const u8, null), c.parameter("application_name"));
    c.close();
    a.finish();
    b.finish();
}

test "prepare, a Statement's run and its close take their own timeouts" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    const prep_reads = [_]Step{ .{ .read = 'P' }, .{ .read = 'D' }, .{ .read = 'S' } };
    const bind_reads = [_]Step{ .{ .read = 'B' }, .{ .read = 'D' }, .{ .read = 'E' }, .{ .read = 'S' } };
    const prepared_reply = msg('1', "") ++ msg('t', "\x00\x00") ++ msg('n', "") ++ msg('Z', "I");
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++
        prep_reads ++ [_]Step{ .{ .sleep = 400 }, .{ .send = canceled_reply } } ++
        prep_reads ++ [_]Step{.{ .send = prepared_reply }} ++
        bind_reads ++ [_]Step{ .{ .sleep = 400 }, .{ .send = msg('2', "") ++ canceled_reply } } ++
        [_]Step{ .{ .read = 'C' }, .{ .read = 'S' }, .{ .sleep = 400 }, .{ .send = canceled_reply } };
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    const cancel_script = [_]Step{ .cancel_request, .hangup };
    try b.start(io, &.{ &cancel_script, &cancel_script, &cancel_script });
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    try testing.expectError(error.Timeout, c.prepare("SELECT pg_sleep(60)", .{ .timeout = .fromMilliseconds(150) }));
    var st = try c.prepare("SET x = 1", .{});
    defer st.deinit();
    try testing.expectError(error.Timeout, st.exec(.{ .timeout = .fromMilliseconds(150) }));
    try testing.expectError(error.Timeout, st.close(.{ .timeout = .fromMilliseconds(150) }));
    try testing.expect(!c.broken);
    c.close();
    a.finish();
    b.finish();
}

const CopyJob = struct {
    fn run(c: *conn.Conn) conn.CallError!void {
        var cp = try c.copyOut("COPY t TO STDOUT", .{ .timeout = .fromSeconds(10) });
        defer cp.deinit();
        while (cp.next() catch |e| switch (e) {
            error.RowsClosed => unreachable,
            else => |x| return x,
        }) |_| {}
    }
};

test "COPY calls take their timeouts and a task's cancellation: the COPY is canceled at the server, the connection goes on" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    const late = [_]Step{ .{ .sleep = 400 }, .{ .send = canceled_reply } };
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok } } ++
        [_]Step{ .{ .read = 'Q' }, .{ .send = msg('H', "\x00\x00\x00") ++ msg('d', "1\n") } } ++ late ++
        [_]Step{ .{ .read = 'Q' }, .{ .send = msg('G', "\x00\x00\x00") }, .{ .read = 'd' }, .{ .read = 'c' } } ++ late ++
        [_]Step{ .{ .read = 'Q' }, .{ .send = msg('W', "\x01\x00\x00") } } ++ late ++
        // The drain ended this side of the COPY BOTH.
        [_]Step{ .{ .read = 'c' }, .{ .read = 'Q' }, .{ .send = msg('H', "\x00\x00\x00") } } ++ late ++
        extended_reads ++ [_]Step{.{ .send = set_reply }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    const cancel_script = [_]Step{ .cancel_request, .hangup };
    try b.start(io, &.{ &cancel_script, &cancel_script, &cancel_script, &cancel_script });
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    {
        var cp = try c.copyOut("COPY t TO STDOUT", .{ .timeout = .fromMilliseconds(150) });
        defer cp.deinit();
        try testing.expectEqualStrings("1\n", (try cp.next()).?);
        try testing.expectError(error.Timeout, cp.next());
    }
    {
        var cp = try c.copyIn("COPY t FROM STDIN", .{ .timeout = .fromMilliseconds(150) });
        defer cp.deinit();
        try cp.writer().writeAll("1\n");
        try testing.expectError(error.Timeout, cp.finish());
    }
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{ .timeout = .fromMilliseconds(150) });
        defer cb.deinit();
        try testing.expectError(error.Timeout, cb.next());
    }
    var fut = try io.concurrent(CopyJob.run, .{c});
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
    try testing.expect(!c.broken);
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    c.close();
    a.finish();
    b.finish();
}

const CopyJobNoTimeout = struct {
    fn run(c: *conn.Conn) conn.CallError!void {
        var cp = try c.copyOut("COPY t TO STDOUT", .{});
        defer cp.deinit();
        while (cp.next() catch |e| switch (e) {
            error.RowsClosed => unreachable,
            else => |x| return x,
        }) |_| {}
    }
};

test "a canceled task reading a COPY without a timeout: canceled at the server, the connection goes on" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var a: Fake = undefined;
    const main_script = [_]Step{ .startup, .{ .send = trust_ok }, .{ .read = 'Q' }, .{ .send = msg('H', "\x00\x00\x00") }, .{ .sleep = 400 }, .{ .send = canceled_reply } } ++
        extended_reads ++ [_]Step{.{ .send = set_reply }};
    try a.start(io, &.{&main_script});
    var b: Fake = undefined;
    try b.start(io, &.{&.{ .cancel_request, .hangup }});
    var rd: RouteDialer = .{ .ports = &.{ a.port(), b.port() } };
    var d: conn.Diagnostic = .{};
    const c = try connectWith(io, "host=127.0.0.1 port=1 sslmode=disable", &d, .{ .dial = rd.dialer() });
    var fut = try io.concurrent(CopyJobNoTimeout.run, .{c});
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
    try testing.expectEqualStrings("SET", (try c.exec("SET x = 1", .{})).tag());
    c.close();
    a.finish();
    b.finish();
}

// ── PQping and the connection accessors ─────────────────────────────────────

test "ping: libpq's verdicts — up, refusing, no answer, never tried" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    const env: Env = .{};
    const e = env.sc.environment("tester");
    var buf: [192]u8 = undefined;
    const Case = struct { script: []const Step, want: conn.Ping };
    const cases = [_]Case{
        // Logged in: up.
        .{ .script = &.{ .startup, .{ .send = trust_ok } }, .want = .ok },
        // A refused login is still a server that answers.
        .{ .script = &.{ .startup, .{ .send = errorFields("28P01", "password authentication failed") } }, .want = .ok },
        // An authentication request with no password to give: the server is up.
        .{ .script = &.{ .startup, .{ .send = msg('R', "\x00\x00\x00\x03") } }, .want = .ok },
        // Starting up, shutting down: up but refusing (PQPING_REJECT).
        .{ .script = &.{ .startup, .{ .send = errorFields("57P03", "the database system is starting up") } }, .want = .reject },
        // A peer that hangs up without a word.
        .{ .script = &.{.startup}, .want = .no_response },
    };
    for (cases) |case| {
        var f: Fake = undefined;
        const scripts = [_][]const Step{case.script};
        try f.start(io, &scripts);
        const got = conn.pingConninfo(testing.allocator, io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable connect_timeout=10", .{f.port()}), e);
        f.finish();
        try testing.expectEqual(case.want, got);
    }
    // Nothing listens: no response.
    const dead = try deadPort(io);
    try testing.expectEqual(conn.Ping.no_response, conn.pingConninfo(testing.allocator, io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{dead}), e));
    // Options that cannot be used: never attempted.
    try testing.expectEqual(conn.Ping.no_attempt, conn.pingConninfo(testing.allocator, io, "host='127.0.0.1", e));
    try testing.expectEqual(conn.Ping.no_attempt, conn.pingConninfo(testing.allocator, io, "sslmode=sometimes", e));
}

test "accessors: what the connection was made with (PQdb, PQuser, PQhost, PQport, PQoptions, PQstatus, PQserverVersion)" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var buf: [192]u8 = undefined;
    {
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=u dbname=db options=-cx=1 password=pw", .{f.port()}), &d);
        try testing.expectEqualStrings("db", c.database());
        try testing.expectEqualStrings("u", c.userName());
        try testing.expectEqualStrings("pw", c.configuredPassword());
        try testing.expectEqualStrings("127.0.0.1", c.host());
        var ab: [netaddr.max_ip_text_len]u8 = undefined;
        try testing.expectEqualStrings("127.0.0.1", c.hostaddr(&ab));
        try testing.expectEqual(f.port(), c.port());
        try testing.expectEqualStrings("-cx=1", c.options());
        try testing.expectEqual(conn.Conn.Status.ok, c.status());
        try testing.expectEqual(@as(i32, 190000), c.serverVersion());
        // No TLS: no attributes at all.
        try testing.expectEqual(@as(usize, 0), c.sslAttributeNames().len);
        try testing.expectEqual(@as(?[]const u8, null), c.sslAttribute("library"));
        c.close();
        f.finish();
    }
    {
        // Without dbname the database is the user's name; no password is "".
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = trust_ok } }});
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable user=solo", .{f.port()}), &d);
        try testing.expectEqualStrings("solo", c.database());
        try testing.expectEqualStrings("", c.configuredPassword());
        try testing.expectEqualStrings("", c.options());
        c.close();
        f.finish();
    }
}

test "CopyBoth.poll: false when the time passes first, the stream going on; true once a message is here" {
    var threaded = startThreaded();
    defer threaded.deinit();
    const io = threaded.io();
    var f: Fake = undefined;
    const script = [_]Step{
        .startup,                                                                        .{ .send = trust_ok },
        .{ .read = 'Q' },                                                                .{ .send = msg('W', "\x01\x00\x00") ++ msg('d', "one") },
        .{ .read = 'd' },                                                                .{ .sleep = 400 },
        .{ .send = msg('d', "two") },                                                    .{ .read = 'c' },
        .{ .send = msg('c', "") ++ msg('C', "START_REPLICATION\x00") ++ msg('Z', "I") },
    };
    try f.start(io, &.{&script});
    var buf: [128]u8 = undefined;
    var d: conn.Diagnostic = .{};
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}), &d);
    {
        var cb = try c.copyBoth("START_REPLICATION 0/0", .{});
        defer cb.deinit();
        try testing.expect(try cb.poll(.fromSeconds(5)));
        try testing.expectEqualStrings("one", (try cb.next()).?);
        // What this side buffered goes out before the wait (the server
        // reads it before its pause).
        try cb.writer().writeAll("status");
        try testing.expect(!try cb.poll(.fromMilliseconds(50)));
        try testing.expect(!c.broken);
        try testing.expect(try cb.poll(.fromSeconds(5)));
        try testing.expect(try cb.poll(.fromMilliseconds(1))); // still here: nothing taken
        try testing.expectEqualStrings("two", (try cb.next()).?);
        try testing.expectEqualStrings("START_REPLICATION", (try cb.finish()).tag());
        try testing.expectError(error.RowsClosed, cb.poll(null));
    }
    try testing.expectEqual(conn.TransactionStatus.idle, c.transactionStatus());
    c.close();
    f.finish();
    try testing.expectEqual(@as(usize, 0), f.unexpected);
}

const closed_by_server = "server closed the connection unexpectedly\n" ++
    "\tThis probably means the server terminated abnormally\n" ++
    "\tbefore or while processing the request.\n";
const partial_big_row: [5 + 100]u8 = blk: {
    var a: [5 + 100]u8 = @splat('x');
    a[0] = 'D';
    std.mem.writeInt(u32, a[1..5], 100_000, .big); // longer than the read buffer: read into an allocation
    break :blk a;
};

test "the end of a connection under a command: libpq's words for a close, the module's for a failed read" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        // The server closes with our query unread: the kernel resets the
        // connection, a failed read and not an end of stream.
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .sleep = 300 }, .hangup }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqualStrings("connection to the server lost\n", r.error_message);
        c.close();
        finishQueries(&f);
    }
    // The server closes (end of stream) in the middle of a message read
    // into an allocation: libpq's pqReadData text, first thing in the
    // reply and behind a message already taken.
    const replies = [_][]const u8{ &partial_big_row, msg('T', rd_one_int) ++ &partial_big_row };
    inline for (replies) |reply| {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = reply }, .hangup }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqualStrings(closed_by_server, r.error_message);
        c.close();
        finishQueries(&f);
    }
}

test "a violation as libpq's result: found first in a reply or behind a message, and taken once" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A message over max_message_len first in the reply (readBackend) ...
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = "D\x00\x00\x07\xd0" } }, .{ .max_message_len = 1000 });
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqualStrings("cannot allocate memory for input buffer\n", r.error_message);
        try testing.expectEqualStrings("cannot allocate memory for input buffer\n", conn.libpq.errorMessage(c));
        try testing.expect(c.broken);
        // ... and the command is over: the next call has nothing more.
        try testing.expect((try conn.libpq.getResult(c)) == null);
        try testing.expectEqualStrings("cannot allocate memory for input buffer\n", conn.libpq.errorMessage(c));
        c.close();
        finishQueries(&f);
    }
    // A bad header behind a RowDescription (parseBuffered).
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = msg('T', rd_one_int) ++ "Z\x00\x00\x00\x02" } }, .{});
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqualStrings("lost synchronization with server: got message type \"Z\", length 2\n", r.error_message);
        try testing.expect((try conn.libpq.getResult(c)) == null);
        c.close();
        finishQueries(&f);
    }
    // A message over max_message_len behind a RowDescription (parseBuffered).
    {
        var f: Fake = undefined;
        const c = try withQueries(io, &f, &.{ .{ .read = 'Q' }, .{ .send = msg('T', rd_one_int) ++ "D\x00\x00\x07\xd0" } }, .{ .max_message_len = 1000 });
        var r = try conn.libpq.exec(c, "SELECT 1");
        defer r.deinit();
        try testing.expectEqual(Status.fatal_error, r.status);
        try testing.expectEqualStrings("cannot allocate memory for input buffer\n", r.error_message);
        c.close();
        finishQueries(&f);
    }
}

/// A ParameterStatus whose whole message (length field included) is `total` bytes.
fn paramStatusOfLen(comptime total: usize) []const u8 {
    const name = "xxxxxxxxxx";
    const pad: [total - 4 - name.len - 2]u8 = @splat('v');
    return msg('S', name ++ "\x00" ++ &pad ++ "\x00");
}

test "startup: libpq's desync guard after AuthenticationOk, as on a query" {
    const ok = comptime msg('R', "\x00\x00\x00\x00");
    const rest = comptime msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A short type of exactly 30000 bytes and a long one of 30001 and more are taken.
    const notice = comptime msg('N', "SNOTICE\x00C00000\x00M" ++ &@as([30001]u8, @splat('n')) ++ "\x00\x00");
    const takes = comptime [_][]const u8{ paramStatusOfLen(30000), notice };
    inline for (takes) |extra| {
        var f: Fake = undefined;
        try f.start(io, &.{&.{ .startup, .{ .send = ok ++ extra ++ rest } }});
        var buf: [128]u8 = undefined;
        var d: conn.Diagnostic = .{};
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=disable", .{f.port()}), &d);
        c.close();
        f.finish();
    }
    // A short type of 30001 bytes: libpq's "lost synchronization".
    try expectRefused(&.{&.{ .startup, .{ .send = ok ++ comptime paramStatusOfLen(30001) ++ rest } }}, "host=127.0.0.1 port={d} sslmode=disable", error.ProtocolViolation);
}

test "a canceled connect stops at the name lookup: no further host, no attempt" {
    const Body = struct {
        fn run() !void {
            var d: conn.Diagnostic = .{};
            try testing.expectError(error.Canceled, connectTo(testing.io, "host=localhost,localhost port=1 sslmode=disable", &d));
            try testing.expectEqual(0, d.attemptList().len);
        }
    };
    try testkit.cancel.inCanceledTask(Body.run, .{});
}
