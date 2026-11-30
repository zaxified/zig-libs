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
};

const Seen = struct {
    done: bool = false,
    ssl_requests: usize = 0,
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
    const env: Env = .{};
    var r = try env.resolve(info);
    defer r.deinit();
    return conn.connect(testing.allocator, io, &r, .{ .env = env.sc.environment("tester") }, diag);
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
    try testing.expectError(error.TargetSessionAttrsUnsupported, connectTo(io, "host=127.0.0.1 target_session_attrs=read-write", &d));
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
