// SPDX-License-Identifier: MIT

//! An upgrade request over TLS, where a connection that was just dialed may
//! speak HTTP/2 (ALPN): what `Client` does with one that ends before its
//! SETTINGS, and with one that takes no extended CONNECT when the request is
//! made again. In the clear a new connection is HTTP/1.1 always, so neither
//! can be met there.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const Client = @import("Client.zig");
const h1 = @import("h1.zig");
const tls_listener = @import("tls_listener.zig");
const Server = @import("Server.zig");

/// A server that does with each connection in turn what its script says.
const Peer = struct {
    io: std.Io,
    listener: *net.Server,
    /// Offers HTTP/1.1 alone.
    old: tlsserver.Config,
    /// Offers HTTP/2 alone.
    new: tlsserver.Config,
    script: []const Step,
    /// Connections whose step was done.
    served: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(u32) = .init(0),
    /// Half of a record is with the client, the other half held back.
    halved: std.atomic.Value(u32) = .init(0),

    const Step = enum {
        /// HTTP/1.1: a request answered and the connection kept, then the next
        /// one read and the connection ended without an answer.
        answer_then_end,
        /// HTTP/2, ended in order before anything was said.
        end_before_settings,
        /// HTTP/2 with SETTINGS that allow no extended CONNECT; stays open.
        plain_settings,
        /// HTTP/1.1: a 101 to whatever is asked.
        switch_protocols,
        /// HTTP/2: a request answered, then a PING of whose record half
        /// arrives; the other half comes with the answer to the next request.
        half_record,

        fn config(step: Step, p: *const Peer) *const tlsserver.Config {
            return switch (step) {
                .answer_then_end, .switch_protocols => &p.old,
                .end_before_settings, .plain_settings, .half_record => &p.new,
            };
        }
    };

    /// One connection. It stays where it is: the session points into it.
    const Held = struct {
        stream: net.Stream,
        session: *tls_listener.Session,
        in: net.Stream.Reader,
        out: net.Stream.Writer,
        read_buf: [4096]u8,
        write_buf: [1024]u8,
        sock_buf: [1024]u8,
        half: Halving,
        ended: bool,
    };

    /// Between a session and its socket: while `hold` is set, half of what
    /// the session writes next stays here, until something follows it.
    const Halving = struct {
        w: std.Io.Writer,
        to: *std.Io.Writer,
        rest: std.ArrayList(u8) = .empty,
        hold: bool = false,
        halved: bool = false,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const h: *Halving = @alignCast(@fieldParentPtr("w", w));
            const gpa = testing.allocator;
            var n: usize = 0;
            h.rest.appendSlice(gpa, w.buffered()) catch return error.WriteFailed;
            w.end = 0;
            for (data, 1..) |bytes, i| for (0..if (i == data.len) splat else 1) |_| {
                h.rest.appendSlice(gpa, bytes) catch return error.WriteFailed;
                n += bytes.len;
            };
            const send = if (!h.hold) h.rest.items.len else if (h.halved) 0 else h.rest.items.len / 2;
            if (h.hold and send != 0) h.halved = true;
            try h.to.writeAll(h.rest.items[0..send]);
            try h.to.flush();
            const left = h.rest.items.len - send;
            std.mem.copyForwards(u8, h.rest.items[0..left], h.rest.items[send..]);
            h.rest.shrinkRetainingCapacity(left);
            return n;
        }
    };

    /// Frames of the client, up to the head of its next request.
    fn untilHead(in: *std.Io.Reader) !void {
        while (true) {
            const frame = try in.takeArray(9);
            const len = std.mem.readInt(u24, frame[0..3], .big);
            const kind = frame[3];
            try in.discardAll(len);
            if (kind == 1) return;
        }
    }

    fn run(p: *Peer) void {
        p.serve() catch {};
    }

    fn serve(p: *Peer) !void {
        var held: [4]Held = undefined;
        var n: usize = 0;
        defer for (held[0..n]) |*h| {
            if (!h.ended) h.session.close();
            h.session.destroy();
            h.half.rest.deinit(testing.allocator);
            h.stream.close(p.io);
        };
        for (p.script) |step| {
            const stream = try p.listener.accept(p.io);
            if (p.stop.load(.acquire) != 0) {
                stream.close(p.io);
                return;
            }
            const h = &held[n];
            h.stream = stream;
            // Until the handshake is through there is nothing to end in order.
            h.ended = true;
            h.session = tls_listener.Session.create(testing.allocator, p.io, .{ .config = step.config(p) }) catch |err| {
                stream.close(p.io);
                return err;
            };
            h.half = .{ .w = .{ .vtable = &.{ .drain = Halving.drain }, .buffer = h.session.out_buf }, .to = &h.out.interface };
            n += 1;
            h.in = stream.reader(p.io, h.session.in_buf);
            if (step == .half_record) {
                h.out = stream.writer(p.io, &h.sock_buf);
                _ = try h.session.handshake(&h.in.interface, &h.half.w, &h.read_buf, &h.write_buf);
            } else {
                h.out = stream.writer(p.io, h.session.out_buf);
                _ = try h.session.handshake(&h.in.interface, &h.out.interface, &h.read_buf, &h.write_buf);
            }
            h.ended = false;
            const in = &h.session.app_in.reader;
            const out = &h.session.app_out.writer;
            var head_buf: [2048]u8 = undefined;
            switch (step) {
                .answer_then_end => {
                    _ = try h1.readHead(in, &head_buf);
                    try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    try out.flush();
                    _ = try h1.readHead(in, &head_buf);
                    try p.end(h);
                },
                .end_before_settings => try p.end(h),
                .plain_settings => {
                    // An empty SETTINGS frame: SETTINGS_ENABLE_CONNECT_PROTOCOL stays 0.
                    try out.writeAll("\x00\x00\x00\x04\x00\x00\x00\x00\x00");
                    try out.flush();
                },
                .switch_protocols => {
                    _ = try h1.readHead(in, &head_buf);
                    try out.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
                    try out.flush();
                },
                .half_record => {
                    try out.writeAll("\x00\x00\x00\x04\x00\x00\x00\x00\x00");
                    try out.flush();
                    try in.discardAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len);
                    try untilHead(in);
                    // 200 and the end of stream 1.
                    try out.writeAll("\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88");
                    try out.flush();
                    h.half.hold = true;
                    try out.writeAll("\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "12345678");
                    try out.flush();
                    h.half.hold = false;
                    p.halved.store(1, .release);
                    try untilHead(in);
                    // The rest of that record, then 200 and the end of stream 3.
                    try out.writeAll("\x00\x00\x01\x01\x05\x00\x00\x00\x03\x88");
                    try out.flush();
                },
            }
            p.served.store(p.served.load(.monotonic) + 1, .release);
        }
        // What stays open does so until the client is done with it.
        while (p.stop.load(.acquire) == 0) try p.io.sleep(.fromMilliseconds(1), .awake);
    }

    /// close_notify and the end of our half: the client reads an end in order,
    /// not a reset that could meet one of its writes first.
    fn end(p: *Peer, h: *Held) !void {
        h.session.close();
        h.ended = true;
        try h.stream.shutdown(p.io, .send);
    }
};

/// In place: the peer on a thread and a client that takes HTTP/2 where ALPN chooses it.
const Rig = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    peer: Peer,
    thread: std.Thread,
    client: Client,
    url_buf: [64]u8,
    url: []const u8,

    fn start(r: *Rig, script: []const Peer.Step) !void {
        const gpa = testing.allocator;
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        const io = r.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        r.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer r.listener.deinit(io);
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer r.pair.deinit(gpa);
        r.identity = r.pair.certifiedKey();
        r.peer = .{
            .io = io,
            .listener = &r.listener,
            // `random`: replaced for each connection by its session.
            .old = .{ .certificate = .{ .fixed = &r.identity }, .random = undefined, .alpn_protocols = &.{"http/1.1"} },
            .new = .{ .certificate = .{ .fixed = &r.identity }, .random = undefined, .alpn_protocols = &.{"h2"} },
            .script = script,
        };
        r.thread = try std.Thread.spawn(.{}, Peer.run, .{&r.peer});
        r.client = Client.init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn(), .total_timeout_ms = 10_000 });
        r.url = try std.mem.print(&r.url_buf, "https://127.0.0.1:{d}/", .{r.listener.socket.address.getPort()});
    }

    fn stop(r: *Rig) void {
        const io = r.threaded.io();
        r.client.deinit();
        r.peer.stop.store(1, .release);
        // One connection ends a peer that waits for its next.
        const to = net.IpAddress.parse("127.0.0.1", r.listener.socket.address.getPort()) catch unreachable;
        if (to.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        r.thread.join();
        r.listener.deinit(io);
        r.pair.deinit(testing.allocator);
        r.threaded.deinit();
    }

    fn upgrade(r: *Rig) !Client.Response {
        return r.client.request(.get, r.url, .{ .upgrade = .{ .protocol = "websocket" } });
    }

    /// Whether the peer came to the end of `n` steps, and of no more.
    fn served(r: *Rig, n: u32) bool {
        const io = r.threaded.io();
        var waited: u32 = 0;
        while (r.peer.served.load(.acquire) < n) : (waited += 1) {
            if (waited == 10_000) return false;
            io.sleep(.fromMilliseconds(1), .awake) catch return false;
        }
        return r.peer.served.load(.acquire) == n;
    }
};

test "upgrade over TLS: a new HTTP/2 connection that ends before its SETTINGS is the server's failure, and no other is dialed" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    // The second step is for a client that dials again: it would get its 101.
    try r.start(&.{ .end_before_settings, .switch_protocols });
    defer r.stop();
    if (r.upgrade()) |res| {
        var got = res;
        got.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.ConnectionClosed, err);
    try testing.expectEqual(@as(usize, 1), r.client.dialCount());
    try testing.expect(r.served(1));
}

test "https and HTTP/2: the look at a pooled connection that holds half a record ends by its clock, and the request goes out on it" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(&.{.half_record});
    defer r.stop();
    const io = r.threaded.io();
    {
        var res = try r.client.request(.get, r.url, .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(Client.Proto.http2, res.proto());
    }
    var waited: u32 = 0;
    while (r.peer.halved.load(.acquire) == 0) : (waited += 1) {
        try testing.expect(waited < 10_000);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    // Half of the PING's record is in the socket by now; its other half comes
    // only behind the answer to the request that this look stands before.
    try io.sleep(.fromMilliseconds(50), .awake);
    const t0 = std.Io.Clock.awake.now(io);
    var res = try r.client.request(.get, r.url, .{});
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    try testing.expectEqual(Client.Proto.http2, res.proto());
    try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 5_000);
    try testing.expectEqual(@as(usize, 1), r.client.dialCount());
    try testing.expect(r.served(1));
}

test "upgrade over TLS: made again after a pooled connection found dead, it leaves an HTTP/2 connection without extended CONNECT alone and dials HTTP/1.1" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(&.{ .answer_then_end, .plain_settings, .switch_protocols });
    defer r.stop();
    {
        var res = try r.client.request(.get, r.url, .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(Client.Proto.http1_1, res.proto());
    }
    // The pooled connection takes the request and ends; the next one that is
    // dialed speaks HTTP/2, and an upgrade cannot go there.
    var res = try r.upgrade();
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    try testing.expectEqual(Client.Proto.http1_1, res.proto());
    try testing.expectEqual(@as(usize, 3), r.client.dialCount());
    try testing.expect(r.served(3));
}
