// SPDX-License-Identifier: MIT

//! A proxied upload that is answered early goes over a connection which other
//! requests use too: `Client` with `Options.http2`, backend `.http1`. The end of
//! the upload must not be the end of that connection.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");

const h1 = @import("h1.zig");
const h2 = @import("h2.zig");
const Client = @import("Client.zig");
const ProxyHandler = @import("proxy.zig").ProxyHandler;
const Server = @import("Server.zig");

/// An HTTP/2 backend that opens its windows wide, takes nothing behind the head
/// of an upload until it is told to answer, answers, and goes on a while later.
const Backend = struct {
    io: std.Io,
    listener: *net.Server,
    /// Answer the upload.
    answer: std.Io.Event = .unset,
    then: Then,
    connections: std.atomic.Value(usize) = .init(0),
    /// Set before `run` is canceled. A cancelation is delivered once, and the
    /// one that ends a connection (`serve`, whose errors are the connection's)
    /// would leave `run` in an `accept` nothing ends: on a busy machine the
    /// cancel comes before the backend has seen its client close, and the test
    /// binary hung so in a tenth of 32 runs side by side (2027-01-01).
    stopping: std.atomic.Value(bool) = .init(false),

    /// What it does with the rest of the upload after that.
    const Then = enum {
        /// Takes nothing for a while, then all at once.
        pause,
        /// Takes some all the time, 600 KiB a second at first: more than a second
        /// passes until the write that stands there has room.
        slow,
    };

    fn run(b: *Backend) void {
        while (!b.stopping.load(.acquire)) {
            const s = b.listener.accept(b.io) catch return;
            defer s.close(b.io);
            _ = b.connections.fetchAdd(1, .acq_rel);
            b.serve(s) catch {};
        }
    }

    fn serve(b: *Backend, s: net.Stream) !void {
        const gpa = testing.allocator;
        const rbuf = try gpa.alloc(u8, 30 << 10);
        defer gpa.free(rbuf);
        var sr = s.reader(b.io, rbuf);
        var sw = s.writer(b.io, &.{});
        var conn: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = 1 << 30 } });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        try conn.sendPreface(&wire);
        try conn.sendWindowUpdate(&wire, 0, 1 << 30);
        var slow_steps: u32 = 0;
        while (true) {
            if (slow_steps != 0) {
                slow_steps -= 1;
                try b.io.sleep(.fromMilliseconds(50), .awake);
            }
            try sw.interface.writeAll(wire.items);
            wire.clearRetainingCapacity();
            const bytes = try sr.interface.peekGreedy(1);
            try conn.recv(bytes, &wire, &events);
            sr.interface.toss(bytes.len);
            defer events.clearRetainingCapacity();
            for (events.items) |*ev| {
                defer ev.deinit(gpa);
                if (ev.* != .headers) continue;
                const id = ev.headers.stream_id;
                if (ev.headers.end_stream) {
                    try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "200" }}, false);
                    try conn.sendData(&wire, id, "ok", false);
                    try conn.sendHeaders(&wire, id, &.{
                        .{ .name = "grpc-status", .value = "7" },
                        .{ .name = "x-warning", .value = "1" },
                        .{ .name = "x-warning", .value = "2" },
                    }, true);
                    continue;
                }
                // What it sends carries the kernel's word for what arrived, and a write
                // that waited goes on. So that this does not come with the answer:
                while (!b.answer.isSet()) {
                    try conn.sendWindowUpdate(&wire, 0, 1);
                    try sw.interface.writeAll(wire.items);
                    wire.clearRetainingCapacity();
                    try b.io.sleep(.fromMilliseconds(20), .awake);
                }
                try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "413" }}, true);
                try sw.interface.writeAll(wire.items);
                wire.clearRetainingCapacity();
                switch (b.then) {
                    .pause => try b.io.sleep(.fromMilliseconds(300), .awake),
                    .slow => slow_steps = 60,
                }
            }
        }
    }
};

fn flood(io: std.Io, s: net.Stream, sent: *std.atomic.Value(usize)) void {
    var sw = s.writer(io, &.{});
    const zeros: [16384]u8 = @splat('0');
    while (true) {
        sw.interface.writeAll(&zeros) catch return;
        _ = sent.fetchAdd(zeros.len, .acq_rel);
    }
}

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

fn status(r: *std.Io.Reader) !u16 {
    var head_buf: [1024]u8 = undefined;
    return (try h1.ResponseHead.parse(try h1.readHead(r, &head_buf))).status;
}

/// `prime`: dials the origin and leaves an HTTP/2 connection in the client's pool.
pub fn run(prime: *const fn (client: *Client, url: []const u8) anyerror!void) !void {
    try early(prime, .pause);
    // Elsewhere nobody can tell what the socket's queue gives to the peer.
    if (@import("builtin").os.tag == .linux) try early(prime, .slow);
}

fn early(prime: *const fn (client: *Client, url: []const u8) anyerror!void, then: Backend.Then) !void {
    errdefer std.debug.print("the backend's way: {t}\n", .{then});
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("h2 backend listen failed ({t})", .{err});
    var backend: Backend = .{ .io = io, .listener = &listener, .then = then };
    var backing = try io.concurrent(Backend.run, .{&backend});
    defer {
        backend.stopping.store(true, .release);
        backing.cancel(io);
        listener.deinit(io);
    }
    const port = listener.socket.address.getPort();
    var client = Client.init(io, gpa, .{ .http2 = .alpn() });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    try prime(&client, try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port}));
    var ph = try ProxyHandler.init(.{ .client = &client, .backend = .{ .host = "127.0.0.1", .port = port } });
    var front = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph, .max_body_bytes = 1 << 30 });
    defer front.deinit();
    front.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    const ft = try std.Thread.spawn(.{}, serveWrap, .{&front});
    defer ft.join();
    defer front.shutdown();

    const s = try front.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &.{});
    try sw.interface.writeAll("POST /up HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000000\r\n\r\n");
    var sent: std.atomic.Value(usize) = .init(0);
    const pusher = try std.Thread.spawn(.{}, flood, .{ io, s, &sent });
    defer pusher.join();
    defer s.shutdown(io, .both) catch {};
    // The way to the backend is full, and a write stands in it, when nothing moves any more.
    var before: usize = 0;
    var still: u32 = 0;
    while (still < 5) {
        try io.sleep(.fromMilliseconds(100), .awake);
        const now = sent.load(.acquire);
        still = if (now == before and now != 0) still + 1 else 0;
        before = now;
    }
    backend.answer.set(io);
    try testing.expectEqual(413, try status(&sr.interface));

    // Another request, on the same connection to the backend.
    const other = try front.boundAddress().connect(io, .{ .mode = .stream });
    defer other.close(io);
    var other_buf: [1024]u8 = undefined;
    var other_in = other.reader(io, &other_buf);
    var other_out = other.writer(io, &.{});
    // The upload's end, and what it does to the connection, is behind this.
    try io.sleep(.fromMilliseconds(if (then == .pause) 100 else 1500), .awake);
    try other_out.interface.writeAll("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    try testing.expectEqual(200, try status(&other_in.interface));
    // With all trailers, which nobody announced.
    const rest = "2\r\nok\r\n0\r\ngrpc-status: 7\r\nx-warning: 1\r\nx-warning: 2\r\n\r\n";
    try testing.expectEqualStrings(rest, try other_in.interface.take(rest.len));
    try testing.expectEqual(1, backend.connections.load(.acquire));
}
