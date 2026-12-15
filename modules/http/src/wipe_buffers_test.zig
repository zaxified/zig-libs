// SPDX-License-Identifier: MIT

//! `Client.Options.wipe_buffers`, end to end against this module's server:
//! one exchange carries a token in every place a login does (the URL, an
//! `Authorization` header, the request body, a response header, the response
//! body), then the test looks for it in what the client keeps and in every
//! block it gives back.
//!
//! Two instruments. The pooled connection's buffers are read directly. Freed
//! blocks go through `testkit.WipeSpy` without a needle, where "dirty" is "not
//! all zero": in a safe build `Allocator.free` fills the block with 0xaa first,
//! so a missing wipe shows in every mode, not only an optimized one. With the
//! option off the same exchange must leave the token in the buffers; that is
//! the control that the search finds anything at all.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const http = @import("root.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");
const h2_client = @import("h2_client.zig");
const bufpool = @import("bufpool.zig");
const h1 = @import("h1.zig");

/// In every secret the exchange carries, both ways.
const mark = "sEcReT7w1p3mArK";
const sent_header = "Bearer " ++ mark ++ "-in-header";
const sent_body = "password=" ++ mark ++ "-in-body";
const answer = "{\"access_token\":\"" ++ mark ++ "-in-answer\"}";
/// `answer` as a gzip member (a stored deflate block; zlib made it, with its CRC-32 and length).
const gz_answer = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x01\x2c\x00\xd3\xff\x7b\x22\x61\x63\x63\x65\x73\x73\x5f\x74\x6f\x6b\x65\x6e\x22\x3a\x22\x73\x45\x63\x52\x65\x54\x37\x77\x31\x70\x33\x6d\x41\x72\x4b\x2d\x69\x6e\x2d\x61\x6e\x73\x77\x65\x72\x22\x7d\xb5\x3e\x98\x82\x2c\x00\x00\x00";

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.startsWith(u8, req.path, "/moved")) return rw.redirect(req, "/login?t=" ++ mark, 307);
    if (std.mem.startsWith(u8, req.path, "/gz")) {
        try rw.setHeader("Content-Encoding", "gzip");
        return rw.writeAll(gz_answer);
    }
    if (std.mem.startsWith(u8, req.path, "/chain")) return rw.redirect(req, "/moved?t=" ++ mark, 307);
    if (std.mem.startsWith(u8, req.path, "/bad")) return rw.redirect(req, "http://127.0.0.1:99999/x?t=" ++ mark, 302);
    const auth = req.header("authorization") orelse return error.NoCredentials;
    if (!std.mem.eql(u8, auth, sent_header)) return error.WrongCredentials;
    var buf: [128]u8 = undefined;
    const n = try req.reader().readSliceShort(&buf);
    if (!std.mem.eql(u8, buf[0..n], sent_body)) return error.WrongBody;
    try rw.setHeader("Set-Cookie", "sid=" ++ mark ++ "-in-cookie");
    try rw.writeAll(answer);
}

const Transport = enum { h1_plain, h1_tls, h2_tls };

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

/// Bytes of the marks found in the buffers of the idle pooled connection.
fn marksKept(c: *Client) usize {
    const conn = c.pool.idle.items[0].conn;
    var n = std.mem.count(u8, conn.slab, mark);
    if (conn.h2) |h| {
        n += std.mem.count(u8, h.session.wire.allocatedSlice(), mark);
        n += std.mem.count(u8, h.session.conn.recv_buf.allocatedSlice(), mark);
        n += std.mem.count(u8, h.session.conn.hpack_block.allocatedSlice(), mark);
    }
    return n;
}

/// What `wipeUsed` promises about the idle pooled connection, beyond the token: the
/// parts of its buffers that the exchange used (or could have used) are all zero.
fn buffersZero(c: *Client) !void {
    const conn = c.pool.idle.items[0].conn;
    if (conn.h2) |h| {
        const rc = &h.session.conn;
        try testing.expect(std.mem.allEqual(u8, h.session.wire.unusedCapacitySlice(), 0));
        try testing.expect(std.mem.allEqual(u8, rc.recv_buf.items[0..rc.recv_pos], 0));
        try testing.expect(std.mem.allEqual(u8, rc.recv_buf.unusedCapacitySlice(), 0));
        try testing.expect(std.mem.allEqual(u8, rc.hpack_block.allocatedSlice(), 0));
    } else {
        try testing.expect(std.mem.allEqual(u8, conn.head_buf, 0));
        try testing.expect(std.mem.allEqual(u8, conn.body_buf, 0));
    }
}

fn login(client: *Client, scheme: []const u8, port: u16, path: []const u8) !void {
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}{s}", .{ scheme, port, path });
    var res = try client.request(.post, url, .{
        .headers = &.{.{ .name = "Authorization", .value = sent_header }},
        .body = sent_body,
    });
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    const body = try res.readAllAlloc(testing.allocator, 4096);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings(answer, body);
}

fn rig(transport: Transport, wipe: bool) !void {
    if (comptime !Server.tls_enabled) if (transport != .h1_plain) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    const cfg: tlsserver.Config = .{
        .certificate = .{ .fixed = &ck },
        .random = undefined, // replaced per connection by the server
        .alpn_protocols = &.{ "h2", "http/1.1" },
    };
    var server = Server.init(io, gpa, .{
        .handler = handler,
        // `-Dhttp-tls=false`: `TlsOptions` is void, so the TLS arm must not be analysed.
        .tls = if (comptime !Server.tls_enabled) null else if (transport == .h1_plain) null else .{ .config = &cfg },
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = if (transport == .h2_tls) .alpn() else null,
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10_000,
        .wipe_buffers = wipe,
    });
    // The pool's own list holds no secret and is not wiped: keep it out of
    // the count.
    client.pool.gpa = gpa;
    {
        defer client.deinit();
        const scheme = if (transport == .h1_plain) "http" else "https";
        // The second exchange runs on the wiped connection. The third follows a
        // redirect with a token in its URL (an h1 hop dials anew).
        for ([_][]const u8{ "/login", "/login", "/moved?t=" ++ mark }, [_]?usize{ 1, 1, null }) |path, dials| {
            try login(&client, scheme, port, path);
            try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
            const kept = marksKept(&client);
            if (wipe) try buffersZero(&client);
            if (wipe) try testing.expectEqual(@as(usize, 0), kept) else try testing.expect(kept > 0);
            if (dials) |n| try testing.expectEqual(n, client.dialCount());
        }
    }
    if (wipe) {
        try testing.expect(spy.zero_frees >= 2); // at the least a connection and its buffers
        try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    } else try testing.expect(spy.dirty_frees > 0);
}

test "wipe_buffers: nothing of an exchange stays in a pooled connection or a freed block (h1)" {
    try rig(.h1_plain, true);
}

test "wipe_buffers: nothing of an exchange stays in a pooled connection or a freed block (h1 over TLS)" {
    try rig(.h1_tls, true);
}

test "wipe_buffers: nothing of an exchange stays in a pooled connection or a freed block (h2 over TLS)" {
    try rig(.h2_tls, true);
}

test "wipe_buffers off (control): the same exchange leaves the token in the buffers on every transport" {
    try rig(.h1_plain, false);
    try rig(.h1_tls, false);
    try rig(.h2_tls, false);
}

test "wipe_buffers: a connection that is not pooled is zero when it is freed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = handler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();

    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{ .pool = .{ .enabled = false }, .wipe_buffers = true });
    defer client.deinit();
    try login(&client, "http", server.boundAddress().getPort(), "/login");
    try testing.expectEqual(@as(usize, 2), spy.zero_frees); // the connection and its buffers
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

/// Fails one allocation, the `left`-th from now; -1: none.
const FailOnce = struct {
    child: std.mem.Allocator,
    left: std.atomic.Value(isize) = .init(-1),

    fn allocator(f: *FailOnce) std.mem.Allocator {
        return .{ .ptr = f, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }
    fn alloc(ctx: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        if (f.left.load(.monotonic) >= 0 and f.left.fetchSub(1, .monotonic) == 0) return null;
        return f.child.rawAlloc(n, alignment, ra);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        f.child.rawFree(memory, alignment, ra);
    }
};

test "wipe_buffers: an h2 request that fails half-way leaves no header on the connection that stays pooled" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = undefined, .alpn_protocols = &.{"h2"} };
    var server = Server.init(io, gpa, .{ .handler = handler, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var failing: FailOnce = .{ .child = gpa };
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/login", .{port});
    // Longer than the header blocks before it, so that writing it allocates.
    const value = try std.mem.concat(gpa, u8, &@as([100][]const u8, @splat(mark)));
    defer gpa.free(value);
    var failed: usize = 0;
    for (0..200) |n| {
        // A connection of its own for each: its buffers are still small.
        var client = Client.init(io, failing.allocator(), .{
            .tls = .{ .verify = .insecure_no_verify },
            .http2 = .alpn(),
            .connect_timeout_ms = 3000,
            .total_timeout_ms = 10_000,
            .wipe_buffers = true,
        });
        defer client.deinit();
        try login(&client, "https", port, "/login");
        failing.left.store(@intCast(n), .monotonic);
        defer failing.left.store(-1, .monotonic);
        if (client.request(.post, url, .{ .headers = &.{.{ .name = "Authorization", .value = value }}, .body = value })) |r| {
            var res = r;
            res.deinit();
            break;
        } else |err| if (err != error.OutOfMemory) return err;
        if (client.poolIdleCount() == 0) continue;
        failed += 1;
        try testing.expectEqual(@as(usize, 0), marksKept(&client));
    } else return error.NeverSucceeded;
    try testing.expect(failed > 0);
}

fn h2cRig(wipe: bool) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = handler, .enable_h2c = true });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();

    var pool = try bufpool.BufferPool.init(gpa, 20 * 1024, 1);
    defer pool.deinit();
    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{
        .read_buffer_size = 16 * 1024,
        .write_buffer_size = 4 * 1024,
        .buffer_pool = &pool,
        .wipe_buffers = wipe,
    });
    defer client.deinit();
    {
        const hs = try client.connectH2c("127.0.0.1", server.boundAddress().getPort(), .{});
        defer hs.close();
        const sid = try hs.request(.post, "/login", .{
            .headers = &.{.{ .name = "authorization", .value = sent_header }},
            .body = sent_body,
        });
        var res = try hs.awaitResponse(sid);
        // The caller's memory, freed by the caller: `gpa` here, not the spy.
        defer res.deinit(gpa);
        try testing.expectEqualStrings(answer, res.body);
    }
    const slab = pool.idle.items[0];
    if (wipe) {
        try testing.expect(std.mem.allEqual(u8, slab, 0));
        try testing.expect(spy.zero_frees > 0);
        try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    } else try testing.expect(std.mem.find(u8, slab, mark) != null);
}

test "wipe_buffers: an h2c session returns its slab to the buffer pool zeroed" {
    try h2cRig(true);
}

test "wipe_buffers off (control): the h2c slab goes back with the token in it" {
    try h2cRig(false);
}

/// A round tripper that answers from memory: two redirects whose Location
/// carries the token, a response with the token in a header, a redirect
/// to an address that does not parse, and a response whose head is refused
/// after the token was written into it.
const Rt = struct {
    fn trip(_: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const p = req.url.path;
        if (std.mem.startsWith(u8, p, "/bad")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "http://127.0.0.1:99999/x?t=" ++ mark }} });
        if (std.mem.startsWith(u8, p, "/a")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/b?t=" ++ mark }} });
        if (std.mem.startsWith(u8, p, "/b")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/c?t=" ++ mark }} });
        if (std.mem.startsWith(u8, p, "/c")) return c.synthetic(.{ .headers = &.{.{ .name = "X-Token", .value = mark }}, .body = answer });
        return c.synthetic(.{ .headers = &.{ .{ .name = "X-Token", .value = mark }, .{ .name = "bad name", .value = "x" } } });
    }
};

test "wipe_buffers: a round tripper's redirect URLs, synthetic head and refused head are zero when freed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ true, false }) |wipe| {
        var spy: testkit.WipeSpy = .{ .child = gpa };
        var client = Client.init(io, spy.allocator(), .{ .round_tripper = .{ .round_trip = Rt.trip }, .wipe_buffers = wipe });
        {
            defer client.deinit();
            inline for (.{ false, true }) |plain| {
                var res = try if (plain) client.requestPlain(.get, "http://example.invalid/a", .{}) else client.request(.get, "http://example.invalid/a", .{});
                defer res.deinit();
                try testing.expectEqual(@as(u16, 200), res.status);
                try testing.expectEqualStrings(mark, res.header("x-token").?);
                try testing.expectError(error.BadRedirect, if (plain) client.requestPlain(.get, "http://example.invalid/bad", .{}) else client.request(.get, "http://example.invalid/bad", .{}));
            }
            try testing.expectError(error.InvalidHeader, client.request(.get, "http://example.invalid/refused", .{}));
        }
        // With the option off the same calls free blocks that still hold the token: the search finds anything.
        if (wipe) {
            try testing.expect(spy.zero_frees > 0);
            try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
        } else try testing.expect(spy.dirty_frees > 0);
    }
}

test "wipe_buffers: redirect URLs of request and requestPlain are zero when freed, a refused redirect included" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = handler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{ .pool = .{ .enabled = false }, .wipe_buffers = true });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    inline for (.{ false, true }) |plain| {
        // two hops: /chain -> /moved -> /login, the second frees the first one's URL
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/chain", .{port});
        var res = try if (plain) client.requestPlain(.post, url, .{
            .headers = &.{.{ .name = "Authorization", .value = sent_header }},
            .body = sent_body,
        }) else client.request(.post, url, .{
            .headers = &.{.{ .name = "Authorization", .value = sent_header }},
            .body = sent_body,
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const bad = try std.mem.print(&ub, "http://127.0.0.1:{d}/bad", .{port});
        try testing.expectError(error.BadRedirect, if (plain) client.requestPlain(.get, bad, .{}) else client.request(.get, bad, .{}));
    }
    try testing.expect(spy.zero_frees > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

const NoJar = struct {
    var anchor: u8 = 0;
    fn write(_: *anyopaque, _: http.Url, _: *std.Io.Writer, _: []const u8) std.Io.Writer.Error!bool {
        return false;
    }
    fn store(_: *anyopaque, _: http.Url, _: *const h1.ResponseHead) void {}
    fn jar() Client.CookieJar {
        return .{ .ctx = &anchor, .write_cookies = write, .store = store };
    }
};

test "wipe_buffers: a gzip decoder and the URL copy of a streamed upload are zero when freed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = handler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{
        .pool = .{ .enabled = false },
        .wipe_buffers = true,
        .decompress = .gzip(1 << 20),
        .cookie_jar = NoJar.jar(),
        .total_timeout_ms = 10_000,
    });
    defer client.deinit();
    var ub: [96]u8 = undefined;
    {
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/gz", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expect(res.uncompressed);
        const body = try res.readAllAlloc(gpa, 4096);
        defer gpa.free(body);
        try testing.expectEqualStrings(answer, body);
    }
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/login?t=" ++ mark, .{port});
    const opts: Client.RequestOptions = .{ .headers = &.{.{ .name = "Authorization", .value = sent_header }} };
    {
        var up = try client.requestStreamingPlain(.post, url, opts, null);
        try up.writer().writeAll(sent_body);
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
    }
    {
        var up = try client.requestStreamingPlain(.post, url, opts, null);
        try up.writer().writeAll(sent_body);
        up.abort();
    }
    try testing.expect(spy.zero_frees > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "wipe_buffers: whichever allocation fails, every block freed on the way out is zero" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = undefined, .alpn_protocols = &.{ "h2", "http/1.1" } };
    var server = Server.init(io, gpa, .{ .handler = handler, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var plain_server = Server.init(io, gpa, .{ .handler = handler });
    defer plain_server.deinit();
    plain_server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t2 = try std.Thread.spawn(.{}, serveWrap, .{&plain_server});
    defer t2.join();
    defer plain_server.shutdown();
    const plain_port = plain_server.boundAddress().getPort();

    var failing: FailOnce = .{ .child = gpa };
    var tried: usize = 0;
    // Plain h1 and h1 over TLS from the first byte; h2 on a connection that is already pooled (a second exchange).
    inline for (.{ .plain, .h1, .h2 }) |mode| {
        const h2 = mode == .h2;
        for (0..400) |n| {
            var spy: testkit.WipeSpy = .{ .child = failing.allocator() };
            var client = Client.init(io, spy.allocator(), .{
                .tls = .{ .verify = .insecure_no_verify },
                .http2 = if (h2) .alpn() else null,
                .connect_timeout_ms = 3000,
                .total_timeout_ms = 10_000,
                .wipe_buffers = true,
            });
            client.pool.gpa = gpa;
            var ok = false;
            {
                defer client.deinit();
                // h1: the first request is the one that fails; h2: the second.
                if (h2) try login(&client, "https", port, "/login");
                failing.left.store(@intCast(n), .monotonic);
                defer failing.left.store(-1, .monotonic);
                const res = if (mode == .plain) login(&client, "http", plain_port, "/login") else login(&client, "https", port, "/login");
                if (res) |_| ok = true else |_| tried += 1;
            }
            try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
            if (ok) break;
        } else return error.NeverSucceeded;
    }
    try testing.expect(tried > 0);

    // An h2 exchange that outlives the pool's reference (pool off): the last reference frees the connection.
    {
        var spy: testkit.WipeSpy = .{ .child = gpa };
        var client = Client.init(io, spy.allocator(), .{
            .tls = .{ .verify = .insecure_no_verify },
            .http2 = .alpn(),
            .pool = .{ .enabled = false },
            .connect_timeout_ms = 3000,
            .total_timeout_ms = 10_000,
            .wipe_buffers = true,
        });
        try login(&client, "https", port, "/login");
        client.deinit();
        try testing.expect(spy.zero_frees > 0);
        try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    }
    // connectH2c towards a port nobody listens on: what it allocated before the dial is freed zeroed.
    {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        var l = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        const dead_port = l.socket.address.getPort();
        l.deinit(io);
        var spy: testkit.WipeSpy = .{ .child = gpa };
        var client = Client.init(io, spy.allocator(), .{ .connect_timeout_ms = 3000, .wipe_buffers = true });
        if (client.connectH2c("127.0.0.1", dead_port, .{})) |hs| {
            hs.close();
            return error.ConnectedToNothing;
        } else |_| {}
        client.deinit();
        try testing.expect(spy.zero_frees >= 3); // the session record, its slab and the authority text
        try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    }
}

test "wipe_buffers: a dial that fails after its buffers were allocated frees them zeroed (plain and TLS)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var l = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    const dead_port = l.socket.address.getPort();
    l.deinit(io);

    var spy: testkit.WipeSpy = .{ .child = gpa };
    var client = Client.init(io, spy.allocator(), .{
        .tls = .{ .verify = .insecure_no_verify },
        .connect_timeout_ms = 3000,
        .wipe_buffers = true,
    });
    var ub: [64]u8 = undefined;
    for ([_][]const u8{ "http", "https" }) |scheme| {
        const url = try std.mem.print(&ub, "{s}://127.0.0.1:{d}/", .{ scheme, dead_port });
        if (client.request(.get, url, .{})) |r| {
            var res = r;
            res.deinit();
            return error.ConnectedToNothing;
        } else |_| {}
    }
    client.deinit();
    try testing.expect(spy.zero_frees >= 4); // a connection and its buffers, twice
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}
