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

/// In every secret the exchange carries, both ways.
const mark = "sEcReT7w1p3mArK";
const sent_header = "Bearer " ++ mark ++ "-in-header";
const sent_body = "password=" ++ mark ++ "-in-body";
const answer = "{\"access_token\":\"" ++ mark ++ "-in-answer\"}";

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.startsWith(u8, req.path, "/moved")) return rw.redirect(req, "/login?t=" ++ mark, 307);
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
        .tls = if (transport == .h1_plain) null else .{ .config = &cfg },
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
