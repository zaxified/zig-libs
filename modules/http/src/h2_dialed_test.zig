// SPDX-License-Identifier: MIT

//! A request of `Client` on an HTTP/2 connection that it dialed itself, over
//! TLS, to a server that refuses it, loses it or answers early.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const http = @import("root.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");

const gpa = testing.allocator;

const Origin = struct {
    io: std.Io,
    pair: tlsserver.keys.CertKeyPair,
    ck: tlsserver.CertifiedKey,
    prng: std.Random.DefaultPrng,
    cfg: tlsserver.Config,
    listener: net.Server,
    listening: bool,
    tasks: std.Io.Group,
    /// What each connection does with its request; after the last one nobody
    /// listens any more.
    acts: []const Act,
    conns: std.atomic.Value(u32),
    heads: std.atomic.Value(u32),

    /// `early_close`: `early` with windows larger than any socket, and the
    /// connection closed behind it with the body unread.
    const Act = enum { answer, refuse, goaway, close, early, early_close };

    /// In place.
    fn start(o: *Origin, io: std.Io, acts: []const Act) !void {
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&o.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer o.pair.deinit(gpa);
        o.ck = o.pair.certifiedKey();
        o.prng = .init(0x92);
        o.cfg = .{ .certificate = .{ .fixed = &o.ck }, .random = o.prng.random(), .alpn_protocols = &.{"h2"} };
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        o.listener = any.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        errdefer o.listener.deinit(io);
        o.io = io;
        o.listening = true;
        o.tasks = .init;
        o.acts = acts;
        o.conns = .init(0);
        o.heads = .init(0);
        try o.tasks.concurrent(io, accept, .{o});
    }

    fn stop(o: *Origin) void {
        o.tasks.cancel(o.io);
        if (o.listening) o.listener.deinit(o.io);
        o.pair.deinit(gpa);
    }

    fn url(o: *const Origin, buf: []u8) ![]const u8 {
        return std.mem.print(buf, "https://127.0.0.1:{d}/", .{o.listener.socket.address.getPort()});
    }

    fn accept(o: *Origin) std.Io.Cancelable!void {
        for (o.acts, 0..) |act, i| {
            const s = o.listener.accept(o.io) catch return;
            if (i + 1 == o.acts.len) {
                o.listener.deinit(o.io);
                o.listening = false;
            }
            _ = o.conns.fetchAdd(1, .acq_rel);
            o.tasks.concurrent(o.io, serve, .{ o, s, act }) catch return s.close(o.io);
        }
    }

    fn serve(o: *Origin, s: net.Stream, act: Act) std.Io.Cancelable!void {
        defer s.close(o.io);
        // What is small leaves at once. Held back for an ACK, the answer of
        // `early_close` would be thrown away by the close: the body is unread.
        Server.setTcpNoDelay(s.socket.handle);
        o.talk(s, act) catch return;
    }

    fn talk(o: *Origin, s: net.Stream, act: Act) !void {
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&o.cfg, &o.ck));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var r = s.reader(o.io, in_buf);
        var w = s.writer(o.io, out_buf);
        var tls = tlsserver.Connection.init(&o.cfg, &r.interface, &w.interface, joiner);
        defer tls.deinit();
        try tls.handshake();

        const wide = act == .early_close;
        var conn: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = if (wide) 1 << 30 else h2.default_initial_window_size } });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        try conn.sendPreface(&wire);
        if (wide) try conn.sendWindowUpdate(&wire, 0, 1 << 30);
        while (true) {
            if (wire.items.len != 0) try tls.writeAll(wire.items);
            wire.clearRetainingCapacity();
            const bytes = (try tls.read()) orelse return;
            defer events.clearRetainingCapacity();
            defer for (events.items) |*ev| ev.deinit(gpa);
            try conn.recv(bytes, &wire, &events);
            for (events.items) |ev| {
                const id, const end = switch (ev) {
                    .headers => |h| .{ h.stream_id, h.end_stream },
                    .data => |x| .{ x.stream_id, x.end_stream },
                    else => continue,
                };
                const head = ev == .headers;
                if (head) _ = o.heads.fetchAdd(1, .acq_rel);
                switch (act) {
                    .answer => if (end) try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "200" }}, true),
                    .refuse => if (head) try conn.sendRstStream(&wire, id, .refused_stream),
                    // The connection stays, and leaves the stream out.
                    .goaway => if (head) try wire.appendSlice(gpa, &.{ 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }),
                    .close => if (end) return,
                    .early => if (head) {
                        try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "413" }}, false);
                        try conn.sendData(&wire, id, "big", true);
                        try conn.sendRstStream(&wire, id, .no_error);
                    },
                    .early_close => if (head) {
                        try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "413" }}, false);
                        try conn.sendData(&wire, id, "big", true);
                        try conn.sendGoaway(&wire, .no_error, "");
                        return tls.writeAll(wire.items);
                    },
                }
            }
        }
    }
};

/// An `Io` one of whose socket writes fails.
const Nth = struct {
    var base: std.Io = undefined;
    var vt: std.Io.VTable = undefined;
    var written: std.atomic.Value(usize) = .init(0);
    var fails: std.atomic.Value(usize) = .init(0);

    fn io(of: std.Io) std.Io {
        base = of;
        vt = of.vtable.*;
        vt.operate = operate;
        return .{ .userdata = of.userdata, .vtable = &vt };
    }

    fn operate(ud: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .net_write and written.fetchAdd(1, .acq_rel) + 1 == fails.load(.acquire))
            return .{ .net_write = error.ConnectionResetByPeer };
        return base.vtable.operate(ud, op);
    }
};

fn clientOf(io: std.Io) Client {
    return .init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn(), .total_timeout_ms = 20_000 });
}

fn statusOf(c: *Client, method: http.Method, url: []const u8, body: ?[]const u8) !u16 {
    var res = try c.request(method, url, .{ .body = body });
    defer res.deinit();
    return res.status;
}

test "h2 dialed: a request that is refused or lost on a new connection is made again once, by the rule of a pooled one" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { method: http.Method = .post, acts: []const Origin.Act, want: Client.Error!u16 = 200, conns: u32 = 2 };
    for ([_]Case{
        .{ .acts = &.{ .refuse, .answer, .answer } },
        .{ .acts = &.{ .goaway, .answer, .answer } },
        .{ .acts = &.{ .refuse, .refuse, .answer }, .want = error.ConnectionClosed },
        .{ .acts = &.{ .goaway, .goaway, .answer }, .want = error.ConnectionClosed },
        // The server may have it.
        .{ .acts = &.{ .close, .answer }, .want = error.RequestLost, .conns = 1 },
        .{ .method = .put, .acts = &.{ .close, .answer, .answer } },
        .{ .method = .put, .acts = &.{ .close, .close, .answer }, .want = error.ConnectionClosed },
        // Nobody listens for the second one.
        .{ .acts = &.{.refuse}, .want = error.ConnectFailed, .conns = 1 },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var o: Origin = undefined;
        try o.start(io, case.acts);
        defer o.stop();
        var c = clientOf(io);
        defer c.deinit();
        var buf: [64]u8 = undefined;
        try testing.expectEqual(case.want, statusOf(&c, case.method, try o.url(&buf), "body"));
        try testing.expectEqual(case.conns, o.conns.load(.acquire));
        try testing.expectEqual(case.conns, o.heads.load(.acquire));
    }
}

test "h2 dialed: requestStreaming makes a head again whose write failed on a new connection, unless the server may have it" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var writes: usize = 0;
    for ([_]?http.Method{ null, .put, .post }) |m| {
        var o: Origin = undefined;
        try o.start(io, &.{ .answer, .answer, .answer });
        defer o.stop();
        var c = clientOf(Nth.io(io));
        defer c.deinit();
        Nth.written.store(0, .release);
        Nth.fails.store(writes, .release);
        defer Nth.fails.store(0, .release);
        var buf: [64]u8 = undefined;
        const url = try o.url(&buf);
        const begun = c.requestStreaming(m orelse .put, url, .{}, 4);
        if (m == null) {
            // The last one is the head's.
            var up = try begun;
            writes = Nth.written.load(.acquire);
            up.abort();
            continue;
        }
        if (m == .post) {
            try testing.expectError(error.RequestLost, begun);
            try testing.expectEqual(1, c.dialCount());
            continue;
        }
        var up = try begun;
        try up.writer().writeAll("body");
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(2, c.dialCount());
    }
}

test "h2 dialed: an early answer is the result of an upload that could not go on" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // More than the server's window, or than the sockets.
    const all = try gpa.alloc(u8, 32 << 20);
    defer gpa.free(all);
    @memset(all, 'm');
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Via = enum { request, stream, upload, file };
    for ([_]Origin.Act{ .early, .early_close }) |act| for (std.enums.values(Via)) |via| {
        errdefer std.debug.print("{t} {t}\n", .{ act, via });
        const much = if (act == .early) all[0..300_000] else all;
        if (via == .file) try @import("early_answer_test.zig").holes(io, tmp.dir, much.len);
        var o: Origin = undefined;
        try o.start(io, &.{ act, act });
        defer o.stop();
        var c = clientOf(io);
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try o.url(&buf);
        var r: std.Io.Reader = .fixed(much);
        var res = switch (via) {
            .request => try c.request(.put, url, .{ .body = much }),
            .stream => try c.request(.put, url, .{ .body_stream = .{ .reader = &r, .length = much.len } }),
            .upload => res: {
                var up = try c.requestStreaming(.put, url, .{}, much.len);
                try testing.expectError(error.WriteFailed, up.writer().writeAll(much));
                break :res try up.finish();
            },
            .file => {
                try testing.expectEqual(413, try c.putFile(url, tmp.dir, "much", .{}));
                try testing.expectEqual(1, o.heads.load(.acquire));
                continue;
            },
        };
        defer res.deinit();
        try testing.expectEqual(413, res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("big", body);
        try testing.expectEqual(1, o.heads.load(.acquire));
    };
}
