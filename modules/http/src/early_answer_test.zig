// SPDX-License-Identifier: MIT

//! A server that answers before it has the whole request and closes the
//! connection (413, 401): the client's write fails, and the answer that is there
//! counts (`Client.Conn.answerAhead`).

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const http = @import("root.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");

/// More than the sockets between a client and a server that does not read take.
const much_len = 32 << 20;

/// One connection after another. Reads the head of a request and nothing else,
/// answers 413, or nothing, and closes.
const Origin = struct {
    io: std.Io,
    listener: net.Server,
    task: std.Io.Future(void),
    options: Options,
    /// Heads of requests that were not answered with 200.
    heads: std.atomic.Value(usize) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),

    const Options = struct {
        /// The first request of all is answered, its connection kept.
        warm: bool = false,
        silent: bool = false,
        /// The answer is a 408.
        idle: bool = false,
        linger_ms: u32 = 0,
        tls: ?*const tlsserver.Config = null,
        ck: ?*const tlsserver.CertifiedKey = null,
    };

    fn start(o: *Origin, io: std.Io, options: Options) !void {
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        o.* = .{
            .io = io,
            .task = undefined,
            .options = options,
            .listener = any.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}),
        };
        errdefer o.listener.deinit(io);
        o.task = try io.concurrent(run, .{o});
    }

    fn stop(o: *Origin) void {
        o.stopping.store(true, .release);
        o.task.cancel(o.io);
        o.listener.deinit(o.io);
    }

    fn url(o: *const Origin, buf: []u8) ![]const u8 {
        return std.mem.print(buf, "{s}://127.0.0.1:{d}/", .{ if (o.options.tls == null) "http" else "https", o.listener.socket.address.getPort() });
    }

    fn run(o: *Origin) void {
        var warm = o.options.warm;
        while (!o.stopping.load(.acquire)) {
            const s = o.listener.accept(o.io) catch return;
            defer s.close(o.io);
            o.serve(s, warm) catch {};
            warm = false;
        }
    }

    fn serve(o: *Origin, s: net.Stream, warm: bool) !void {
        if (o.options.tls) |cfg| return o.serveTls(s, cfg);
        var rb: [4096]u8 = undefined;
        var r = s.reader(o.io, &rb);
        var w = s.writer(o.io, &.{});
        if (warm) {
            try skipHead(&r.interface);
            try w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
        try skipHead(&r.interface);
        _ = o.heads.fetchAdd(1, .acq_rel);
        if (o.options.silent) return;
        try w.interface.writeAll(if (o.options.idle) "HTTP/1.1 408 Request Timeout\r\nContent-Length: 3\r\n\r\nbig" else answer);
        try s.shutdown(o.io, .send);
        try o.io.sleep(.fromMilliseconds(o.options.linger_ms), .awake);
    }

    fn serveTls(o: *Origin, s: net.Stream, cfg: *const tlsserver.Config) !void {
        const gpa = testing.allocator;
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(cfg, o.options.ck.?));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var r = s.reader(o.io, in_buf);
        var w = s.writer(o.io, out_buf);
        var conn = tlsserver.Connection.init(cfg, &r.interface, &w.interface, joiner);
        defer conn.deinit();
        try conn.handshake();
        _ = try conn.reader().peekGreedy(1); // the record that has the head
        try skipHead(conn.reader());
        _ = o.heads.fetchAdd(1, .acq_rel);
        try conn.writeAll(answer);
        try conn.close();
    }

    const answer = "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\n\r\nbig";

    fn skipHead(r: *std.Io.Reader) !void {
        while (!std.mem.eql(u8, try r.takeDelimiterInclusive('\n'), "\r\n")) {}
    }
};

const Via = enum {
    request,
    plain,
    stream,
    chunked,
    declared,
    declared_plain,
    file,
    file_plain,

    /// The status, and that the body is there with it.
    fn send(via: Via, c: *Client, method: http.Method, url: []const u8, much: []const u8, file: std.Io.Dir) !u16 {
        var res = switch (via) {
            .request => try c.request(method, url, .{ .body = much }),
            .plain => try c.requestPlain(method, url, .{ .body = much }),
            .stream => res: {
                var r: std.Io.Reader = .fixed(much);
                break :res try c.request(method, url, .{ .body_stream = .{ .reader = &r, .length = much.len } });
            },
            .chunked => try upload(try c.requestStreaming(method, url, .{}, null), much),
            .declared => try upload(try c.requestStreaming(method, url, .{}, much.len), much),
            .declared_plain => try upload(try c.requestStreamingPlain(method, url, .{}, much.len), much),
            .file => return c.putFile(url, file, "much", .{}),
            .file_plain => return c.putFilePlain(url, file, "much", .{}),
        };
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(if (res.status == 200) "ok" else "big", body);
        return res.status;
    }

    fn upload(begun: Client.Upload, much: []const u8) !Client.Response {
        var up = begun;
        try testing.expectError(error.WriteFailed, up.writer().writeAll(much));
        return up.finish();
    }
};

/// The file "much": `len` octets that nobody looks at, so it has only holes and
/// costs the disk nothing.
pub fn holes(io: std.Io, dir: std.Io.Dir, len: u64) !void {
    const f = try dir.createFile(io, "much", .{});
    defer f.close(io);
    try f.setLength(io, len);
}

test "early answer: over HTTP/1.1 it is the result, though the body could not be sent, and nothing goes out twice" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try testing.allocator.alloc(u8, much_len);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try holes(io, tmp.dir, much.len);
    for (std.enums.values(Via)) |via| for ([_]bool{ false, true }) |warm| for ([_]http.Method{ .post, .put }) |method| {
        if (method == .post and (via == .file or via == .file_plain)) continue;
        errdefer std.debug.print("{t}, pooled {}, {t}\n", .{ via, warm, method });
        var o: Origin = undefined;
        try o.start(io, .{ .warm = warm, .linger_ms = if (warm) 0 else 30 });
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 20_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try o.url(&buf);
        if (warm) {
            var res = try c.request(.get, url, .{});
            defer res.deinit();
            try testing.expectEqual(200, res.status);
            _ = try res.reader().discardRemaining();
        }
        try testing.expectEqual(413, try via.send(&c, method, url, much, tmp.dir));
        try testing.expectEqual(1, o.heads.load(.acquire));
        try testing.expectEqual(1, c.dialCount());
        // The rest of the body never came: no connection for another request.
        try testing.expectEqual(0, c.pool.idle.items.len);
    };
}

test "early answer: over TLS, too" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng: std.Random.DefaultPrng = .init(0x413);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    const much = try testing.allocator.alloc(u8, much_len);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    var o: Origin = undefined;
    try o.start(io, .{ .tls = &cfg, .ck = &ck });
    defer o.stop();
    var c: Client = .init(io, testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify }, .total_timeout_ms = 20_000 });
    defer c.deinit();
    var buf: [64]u8 = undefined;
    try testing.expectEqual(413, try Via.request.send(&c, .post, try o.url(&buf), much, undefined));
    try testing.expectEqual(1, o.heads.load(.acquire));
}

test "early answer: without one the request fails, or goes out again, as before" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try testing.allocator.alloc(u8, much_len);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    const Case = struct { warm: bool, method: http.Method, err: Client.Error, heads: usize };
    for ([_]Case{
        .{ .warm = true, .method = .post, .err = error.RequestLost, .heads = 1 },
        .{ .warm = true, .method = .put, .err = error.WriteFailed, .heads = 2 },
        .{ .warm = false, .method = .put, .err = error.WriteFailed, .heads = 1 },
    }) |case| {
        var o: Origin = undefined;
        try o.start(io, .{ .warm = case.warm, .silent = true });
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 20_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try o.url(&buf);
        if (case.warm) {
            var res = try c.request(.get, url, .{});
            defer res.deinit();
            _ = try res.reader().discardRemaining();
        }
        try testing.expectError(case.err, Via.request.send(&c, case.method, url, much, undefined));
        try testing.expectEqual(case.heads, o.heads.load(.acquire));
    }
}

test "early answer: a 408 on a pooled connection may be about its idle time, so a request that may be repeated goes out again" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try testing.allocator.alloc(u8, much_len);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    const Case = struct { warm: bool, method: http.Method, heads: usize };
    for ([_]Case{
        .{ .warm = true, .method = .put, .heads = 2 },
        .{ .warm = true, .method = .post, .heads = 1 },
        .{ .warm = false, .method = .put, .heads = 1 },
    }) |case| {
        errdefer std.debug.print("{any}\n", .{case});
        var o: Origin = undefined;
        try o.start(io, .{ .warm = case.warm, .idle = true, .linger_ms = 30 });
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 20_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try o.url(&buf);
        if (case.warm) {
            var res = try c.request(.get, url, .{});
            defer res.deinit();
            _ = try res.reader().discardRemaining();
        }
        try testing.expectEqual(408, try Via.request.send(&c, case.method, url, much, undefined));
        try testing.expectEqual(case.heads, o.heads.load(.acquire));
    }
}
