// SPDX-License-Identifier: MIT

//! `Server` over loopback: what bodies, handlers and clients do that are long, slow, or gone.

const std = @import("std");
const testkit = @import("testkit");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const workerpool = @import("workerpool");
const serve = @import("serve.zig");
const server = @import("server.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const Allocator = std.mem.Allocator;
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Tickets = h.Tickets;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const io = h.io;

fn is(req: *const Request, path: []const u8) bool {
    return std.mem.eql(u8, req.path, path);
}

/// What the handler and the test tell each other.
const Site = struct {
    /// Handlers that wait go on.
    open: std.atomic.Value(bool) = .init(false),
    entered: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),
    early: std.atomic.Value(u32) = .init(0),

    fn of(req: *Request) *Site {
        return @ptrCast(@alignCast(req.context.?));
    }

    fn wait(s: *Site) void {
        while (!s.open.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const s = of(req);
        _ = s.entered.fetchAdd(1, .release);
        defer _ = s.left.fetchAdd(1, .release);
        errdefer _ = s.failed.fetchAdd(1, .release);
        if (req.early_data) _ = s.early.fetchAdd(1, .release);
        if (is(req, "/hello")) return rw.writeAll("hello");
        if (is(req, "/count")) return count(req, rw);
        if (is(req, "/big")) {
            for (0..256) |i| {
                var part: [4096]u8 = undefined;
                for (&part, i * part.len..) |*b, at| b.* = h.octet(at);
                try rw.writeAll(&part);
            }
            return;
        }
        if (is(req, "/slow")) {
            s.wait();
            return rw.writeAll("late");
        }
        if (is(req, "/halves")) {
            try rw.sendInterim(103, &.{.{ .name = "link", .value = "</style.css>; rel=preload" }});
            try rw.declareTrailer("x-sum");
            try rw.writeAll("first,");
            try rw.flush();
            s.wait();
            try rw.writeAll("second");
            return rw.setTrailer("x-sum", "12");
        }
        if (is(req, "/head")) {
            try rw.commitHead();
            return s.wait();
        }
        if (is(req, "/broken")) {
            try rw.commitHead();
            s.wait();
            return error.Broken;
        }
        if (is(req, "/events")) {
            try rw.setHeader("content-type", "text/event-stream");
            for ([_][]const u8{ "data: one\n\n", "data: two\n\n" }) |event| {
                try rw.writeAll(event);
                try rw.flush();
            }
            return s.wait();
        }
        if (is(req, "/tunnel")) {
            try rw.upgrade("websocket");
            const up = req.upgraded(rw).?;
            while (true) {
                const b = up.reader.takeByte() catch |err| switch (err) {
                    error.EndOfStream => return up.writer.writeAll("!"),
                    else => return err,
                };
                try up.writer.writeByte(b);
                try up.writer.flush();
            }
        }
        if (is(req, "/endless")) {
            const part: [4096]u8 = @splat('e');
            while (true) try rw.writeAll(&part);
        }
        rw.setStatus(404);
    }

    /// How many octets came, whether they were the right ones, and the trailer.
    fn count(req: *Request, rw: *ResponseWriter) !void {
        var n: usize = 0;
        var right = true;
        while (true) {
            var buf: [3000]u8 = undefined;
            const got = try req.reader().readSliceShort(&buf);
            for (buf[0..got], n..) |b, i| right = right and b == h.octet(i);
            n += got;
            if (got < buf.len) break;
        }
        try rw.writer().print("{d} {} {s}", .{ n, right, req.trailer("x-end") orelse "-" });
    }

    fn streams(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
        return true;
    }
};

/// A server, its handler's site and one client.
const Rig = struct {
    site: Site = .{},
    server: serve.Server = undefined,
    client: Client = undefined,

    fn init(r: *Rig, gpa: Allocator, tweak: anytype) !void {
        r.* = .{};
        var o = h.plain(Site.handler, &r.site);
        o.http.stream_request = Site.streams;
        o.http.max_body_bytes = null;
        tweak.f(&o);
        try h.begin(&r.server, gpa, o);
        errdefer r.server.deinit();
        try r.client.init(o.address);
        r.client.watch(&r.server);
    }

    fn deinit(r: *Rig) void {
        r.site.open.store(true, .release);
        r.client.deinit();
        r.server.deinit();
    }

    fn visit(r: *Rig, calls: []Call) Visit {
        return .{ .client = &r.client, .remote = r.server.address(), .calls = calls };
    }

    fn entered(r: *Rig, n: u32) !void {
        try reached(&r.site.entered, n);
    }

    /// As many handlers as that are running, now or soon.
    fn running(r: *Rig, n: usize) !void {
        const Want = struct { r: *Rig, n: usize };
        try h.wait(Want{ .r = r, .n = n }, struct {
            fn f(w: Want) bool {
                return w.r.server.stats().running == w.n;
            }
        }.f);
    }

    /// No connection, and no handler.
    fn empty(r: *Rig) !void {
        try h.wait(r, struct {
            fn f(x: *Rig) bool {
                const n = x.server.stats();
                return n.connections == 0 and n.running == 0 and n.waiting == 0;
            }
        }.f);
    }
};

fn reached(counter: *std.atomic.Value(u32), n: u32) !void {
    const Want = struct { counter: *std.atomic.Value(u32), n: u32 };
    try h.wait(Want{ .counter = counter, .n = n }, struct {
        fn f(w: Want) bool {
            return w.counter.load(.acquire) >= w.n;
        }
    }.f);
}

const as_it_is = struct {
    fn f(_: *serve.Options) void {}
};

fn allDone(_: void, v: *Visit) bool {
    for (v.calls) |*c| if (c.end == .open) return false;
    return true;
}

test "a body larger than every window comes whole, with its trailer, and a large answer goes" {
    const small = struct {
        fn f(o: *serve.Options) void {
            o.connections.max_stream_window = 40_000;
            o.connections.max_connection_window = 60_000;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, small);
    defer r.deinit();
    var calls = [_]Call{
        .{ .fields = h.request("POST", "/count"), .upload = 1_000_000, .trailers = &.{.{ .name = "x-end", .value = "yes" }} },
        .{ .fields = h.request("POST", "/count"), .upload = 300_000 },
        .{ .fields = h.request("GET", "/big") },
    };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.run(&v);
    try testing.expectEqualStrings("1000000 true yes", calls[0].body.items);
    try testing.expectEqualStrings("300000 true -", calls[1].body.items);
    try testing.expectEqual(@as(usize, 1 << 20), calls[2].body.items.len);
    for (calls[2].body.items, 0..) |b, i| if (b != h.octet(i)) return error.WrongOctet;
    try r.empty();
}

test "an answer in pieces: the client has each while the handler still works, and hints before, and a trailer behind" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/halves") }};
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return std.mem.eql(u8, x.calls[0].body.items, "first,");
        }
    }.f);
    try testing.expectEqual(@as(u32, 0), r.site.left.load(.acquire));
    r.site.open.store(true, .release);
    try r.client.join(&v);
    const c = &calls[0];
    try testing.expect(std.mem.startsWith(u8, c.text.items, ":status: 103\nlink: </style.css>; rel=preload\n\n:status: 200\n"));
    try testing.expect(std.mem.endsWith(u8, c.text.items, "\nx-sum: 12\n\n"));
    try testing.expectEqualStrings("first,second", c.body.items);
}

test "a head by itself: the client has it while the handler still works" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{ .{ .fields = h.request("GET", "/head") }, .{ .fields = h.request("HEAD", "/head") } };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            for (x.calls) |*c| if (std.mem.find(u8, c.text.items, ":status: 200\n") == null) return false;
            return true;
        }
    }.f);
    try testing.expectEqual(@as(u32, 0), r.site.left.load(.acquire));
    r.site.open.store(true, .release);
    try r.client.join(&v);
    for (&calls) |*c| {
        try testing.expectEqual(Call.End.whole, c.end);
        try testing.expectEqual(@as(usize, 0), c.body.items.len);
    }
}

test "ProxyHandler: the head of a backend's answer goes on before its body, and a failure behind it resets the stream" {
    var site: Site = .{};
    var backend: http.Server = .init(io, testing.allocator, .{ .handler = Site.handler, .context = &site });
    defer backend.deinit();
    try backend.bind();
    const thread: std.Thread = try .spawn(.{}, struct {
        fn run(s: *http.Server) void {
            s.serve() catch {};
        }
    }.run, .{&backend});
    defer thread.join();
    defer backend.shutdown();
    var client: http.Client = .init(io, testing.allocator, .{});
    defer client.deinit();
    var proxy: http.proxy.ProxyHandler = try .init(.{
        .client = &client,
        .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort() },
    });
    var front: serve.Server = undefined;
    try h.begin(&front, testing.allocator, h.plain(http.proxy.ProxyHandler.handler, &proxy));
    defer front.deinit();
    // Before the front waits for its handlers.
    defer site.open.store(true, .release);
    var visitor: Client = undefined;
    try visitor.init(.{ .ip4 = .loopback(0) });
    defer visitor.deinit();
    var calls = [_]Call{ .{ .fields = h.request("GET", "/head") }, .{ .fields = h.request("GET", "/broken") } };
    var v: Visit = .{ .client = &visitor, .remote = front.address(), .calls = &calls };
    defer v.deinit();
    try visitor.send(&v);
    try visitor.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            for (x.calls) |*c| if (std.mem.find(u8, c.text.items, ":status: 200\n") == null) return false;
            return true;
        }
    }.f);
    try testing.expectEqual(@as(u32, 0), site.left.load(.acquire));
    site.open.store(true, .release);
    try visitor.join(&v);
    try testing.expectEqual(Call.End.whole, calls[0].end);
    try testing.expectEqual(Call.End.reset, calls[1].end);
}

/// What a client can decode of a gzip body that may go on.
fn gunzipped(body: []const u8, buf: []u8) []const u8 {
    var in: std.Io.Reader = .fixed(body);
    var out: std.Io.Writer = .fixed(buf);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var d: std.compress.flate.Decompress = .init(&in, .gzip, &window);
    // Where the body breaks off, what is decoded by then waits in the window.
    _ = d.reader.streamRemaining(&out) catch {
        out.writeAll(d.reader.buffered()) catch {};
    };
    return out.buffered();
}

test "events of a compressed stream: the client can read them while the handler still works" {
    var r: Rig = undefined;
    try r.init(testing.allocator, struct {
        fn f(o: *serve.Options) void {
            o.http.compression = .{};
        }
    });
    defer r.deinit();
    var calls = [_]Call{.{ .fields = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/events" },
        .{ .name = "accept-encoding", .value = "gzip" },
    } }};
    var v = r.visit(&calls);
    defer v.deinit();
    const both = "data: one\n\ndata: two\n\n";
    try r.client.send(&v);
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            var buf: [256]u8 = undefined;
            return std.mem.eql(u8, gunzipped(x.calls[0].body.items, &buf), both);
        }
    }.f);
    try testing.expectEqual(@as(u32, 0), r.site.left.load(.acquire));
    r.site.open.store(true, .release);
    try r.client.join(&v);
    try testing.expect(calls[0].has("content-encoding: gzip\n"));
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(both, gunzipped(calls[0].body.items, &buf));
    try testing.expectEqual(Call.End.whole, calls[0].end);
}

/// Event streams that no thread waits for: the handler begins the answer and leaves it open, and whoever
/// has news pushes them.
const Feed = struct {
    lock: std.Io.Mutex = .init,
    list: [16]Subscriber = undefined,
    n: usize = 0,
    opened: u32 = 0,
    /// Noted by the handlers: a connection and a stream of it.
    expected: [16]?struct { *anyopaque, u62 } = @splat(null),
    unexpected: u32 = 0,

    const Subscriber = struct { events: http.mux.Detached, id: u62 };

    fn expect(f: *Feed, conn: *anyopaque, id: u62) error{Full}!void {
        f.lock.lockUncancelable(io);
        defer f.lock.unlock(io);
        for (&f.expected) |*x| if (x.* == null) {
            x.* = .{ conn, id };
            return;
        };
        return error.Full;
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const f: *Feed = @ptrCast(@alignCast(req.context.?));
        try f.expect(server.connectionOf(req).?, @intCast(req.stream_id.?));
        var events: http.sse.EventStream = try .start(rw);
        // Only an answer that has begun stays open.
        try events.send(.{ .retry = 1000, .data = null });
        rw.detach();
    }

    /// On the thread of the connection. `gone` comes before the connection goes, and `publish` pushes under the
    /// same lock: so it never pushes to one that is no more.
    fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const f: *Feed = @ptrCast(@alignCast(ctx.?));
        f.lock.lockUncancelable(io);
        defer f.lock.unlock(io);
        switch (e) {
            .open => |id| {
                for (&f.expected) |*x| {
                    const y = x.* orelse continue;
                    if (y[0] != d.ptr or y[1] != id) continue;
                    x.* = null;
                    break;
                } else f.unexpected += 1;
                f.list[f.n] = .{ .events = d, .id = id };
                f.n += 1;
                f.opened += 1;
            },
            .room => {},
            .gone => |id| for (f.list[0..f.n], 0..) |s, i| {
                if (s.id != id or s.events.ptr != d.ptr) continue;
                f.n -= 1;
                f.list[i] = f.list[f.n];
                break;
            },
        }
    }

    fn publish(f: *Feed, event: http.sse.Event) !usize {
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try http.sse.writeEvent(&w, event);
        f.lock.lockUncancelable(io);
        defer f.lock.unlock(io);
        for (f.list[0..f.n]) |s| {
            s.events.push(s.id, w.buffered()) catch continue;
            s.events.flush() catch {};
        }
        return f.n;
    }

    fn subscribers(f: *Feed) usize {
        f.lock.lockUncancelable(io);
        defer f.lock.unlock(io);
        return f.n;
    }
};

/// One event stream, and what `on_detached` said of it.
const Blocked = struct {
    lock: std.Io.Mutex = .init,
    events: ?http.mux.Detached = null,
    id: u62 = 0,
    rooms: u32 = 0,
    gone: u32 = 0,
    /// `room` after `gone`.
    late: u32 = 0,

    fn handler(_: *Request, rw: *ResponseWriter) anyerror!void {
        var events: http.sse.EventStream = try .start(rw);
        try events.send(.{ .retry = 1000, .data = null });
        rw.detach();
    }

    fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const b: *Blocked = @ptrCast(@alignCast(ctx.?));
        b.lock.lockUncancelable(io);
        defer b.lock.unlock(io);
        switch (e) {
            .open => |id| {
                b.events = d;
                b.id = id;
            },
            .room => {
                b.rooms += 1;
                b.late += @intFromBool(b.gone != 0);
            },
            .gone => b.gone += 1,
        }
    }

    const Seen = struct { open: bool, rooms: u32, gone: u32, late: u32 };

    fn seen(b: *Blocked) Seen {
        b.lock.lockUncancelable(io);
        defer b.lock.unlock(io);
        return .{ .open = b.events != null, .rooms = b.rooms, .gone = b.gone, .late = b.late };
    }

    fn push(b: *Blocked) http.mux.Detached.PushError!void {
        const bytes: [2048]u8 = @splat('x');
        try b.events.?.push(b.id, &bytes);
        b.events.?.flush() catch {};
    }

    /// Pushes until the client's window and the server's buffer are full and stay so: a push says `WouldBlock`
    /// and 200 ms bring no room. Gives how often `room` was told by then.
    fn fill(b: *Blocked) !u32 {
        for (0..10_000) |_| {
            const before = b.seen().rooms;
            b.push() catch |err| {
                if (err != error.WouldBlock) return err;
                var waited: u32 = 0;
                while (b.seen().rooms == before) : (waited += 1) {
                    if (waited == 200) return before;
                    try io.sleep(.fromMilliseconds(1), .awake);
                }
            };
        }
        return error.NeverFull;
    }
};

test "a detached response that was blocked hears of room once, and not after its end" {
    for ([_]bool{ false, true }) |ends| {
        var b: Blocked = .{};
        var o = h.plain(Blocked.handler, &b);
        o.http.on_detached = Blocked.onDetached;
        o.http.on_detached_ctx = &b;
        o.http.max_staged_stream = 4096;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        var c: Client = undefined;
        try c.init(o.address);
        defer c.deinit();
        var calls = [1]Call{.{ .fields = h.request("GET", "/events"), .appetite = 100 }};
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
        defer v.deinit();
        try c.send(&v);
        try h.wait(&b, struct {
            fn f(x: *Blocked) bool {
                return x.seen().open;
            }
        }.f);
        const rooms = try b.fill();
        if (ends) {
            b.events.?.close(b.id);
        } else {
            c.change(&v, {}, struct {
                fn f(_: void, x: *Visit) void {
                    x.calls[0].appetite = std.math.maxInt(usize);
                }
            }.f);
        }
        const Until = struct { b: *Blocked, rooms: u32, ends: bool };
        try h.wait(Until{ .b = &b, .rooms = rooms, .ends = ends }, struct {
            fn f(u: Until) bool {
                return if (u.ends) u.b.seen().gone == 1 else u.b.seen().rooms > u.rooms;
            }
        }.f);
        if (!ends) try b.push();
        try io.sleep(.fromMilliseconds(100), .awake);
        try testing.expectEqual(rooms + @intFromBool(!ends), b.seen().rooms);
        try testing.expectEqual(0, b.seen().late);
    }
}

test "event streams hold no thread, and end with their client" {
    var feed: Feed = .{};
    var o = h.plain(Feed.handler, &feed);
    o.http.on_detached = Feed.onDetached;
    o.http.on_detached_ctx = &feed;
    // One thread for eight streams.
    o.handlers.threads = 1;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(o.address);
    defer c.deinit();
    var calls: [2][4]Call = @splat(@splat(.{ .fields = h.request("GET", "/events") }));
    var visits: [2]Visit = undefined;
    for (&visits, &calls) |*v, *own| v.* = .{ .client = &c, .remote = s.address(), .calls = own };
    defer for (&visits) |*v| v.deinit();
    for (&visits) |*v| try c.send(v);
    try h.wait(&feed, struct {
        fn f(x: *Feed) bool {
            return x.subscribers() == 8;
        }
    }.f);
    try testing.expectEqual(@as(usize, 8), try feed.publish(.{ .event = "news", .data = "one" }));
    for (&visits) |*v| try c.until(v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            for (x.calls) |*call| if (std.mem.find(u8, call.body.items, "data: one\n") == null) return false;
            return true;
        }
    }.f);
    try testing.expect(calls[0][0].has("content-type: text/event-stream\n"));
    // A client goes without a word to its streams.
    c.change(&visits[0], {}, struct {
        fn f(_: void, x: *Visit) void {
            for (x.calls) |*call| {
                call.end = .dropped;
                call.sent_end = true;
            }
        }
    }.f);
    try h.wait(&feed, struct {
        fn f(x: *Feed) bool {
            return x.subscribers() == 4;
        }
    }.f);
    try testing.expectEqual(@as(usize, 4), try feed.publish(.{ .data = "two" }));
    s.stop(.{ .grace_ns = 0 });
    try s.wait();
    try testing.expectEqual(@as(usize, 0), feed.subscribers());
    try testing.expectEqual(@as(u32, 8), feed.opened);
    try testing.expectEqual(@as(u32, 0), feed.unexpected);
}

test "handlers that block hold up neither the other requests of the connection nor other clients" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{
        .{ .fields = h.request("GET", "/slow") },
        .{ .fields = h.request("GET", "/slow") },
        .{ .fields = h.request("GET", "/slow") },
        .{ .fields = h.request("GET", "/hello"), .go = false },
    };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(3);
    r.client.change(&v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[3].go = true;
        }
    }.f);
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.calls[3].end == .whole;
        }
    }.f);
    var other = [_]Call{.{ .fields = h.request("GET", "/big") }};
    var v2 = r.visit(&other);
    defer v2.deinit();
    try r.client.run(&v2);
    try testing.expectEqual(@as(usize, 1 << 20), other[0].body.items.len);
    // The handler of the last answer may not have returned yet.
    try r.running(3);
    r.site.open.store(true, .release);
    try r.client.join(&v);
    for (calls[0..3]) |*c| try testing.expectEqualStrings("late", c.body.items);
}

test "the first windows leave an eighth of the connection's to those that are read" {
    for ([_]u16{ 1, 7, 100, 10_000 }) |streams| {
        for ([_]u64{ 1, 7, 8, 9, 115, 9_999, 11_428, 11_429, 60_001, 1 << 20, (16 << 20) - 1, 16 << 20 }) |most| {
            for ([_]u32{ 1, 999, 40_000, 6 << 20 }) |one| {
                errdefer std.debug.print("{d} streams, connection {d}, stream {d}\n", .{ streams, most, one });
                var o = h.plain(Site.handler, null);
                o.http.limits.max_streams_bidi = streams;
                o.connections.max_connection_window = most;
                o.connections.max_stream_window = one;
                var s: serve.Server = undefined;
                const made = s.init(testing.allocator, io, o);
                // No octet for each: refused, not a server that can stand still.
                if (most * 7 / 8 < streams) {
                    try testing.expectError(error.InvalidOptions, made);
                    continue;
                }
                made catch |err| return switch (err) {
                    error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
                    else => err,
                };
                defer s.deinit();
                const said = &s.engine.user.config.streams;
                const waiting = @as(u64, said.stream_data_bidi_remote) * streams;
                try testing.expect(waiting >= streams and said.stream_data_bidi_remote <= one);
                try testing.expect(said.max_data <= most and said.max_data_window == most);
                // What `quic` asks for before it raises a limit without the client's word, at the
                // first size of the window and at the last.
                for ([_]u64{ said.max_data, most }) |size| {
                    try testing.expect(size > waiting and size - waiting >= size / 8);
                }
            }
        }
    }
}

test "uploads that wait for a handler do not keep the rest of the running ones out" {
    const narrow = struct {
        fn f(o: *serve.Options) void {
            o.handlers.per_connection = running;
            o.http.limits.max_streams_bidi = running + waiting;
            o.connections.max_connection_window = 4 << 20;
            // What waits lies in the transport, but for `min_share` of each request.
            o.http.max_unread = 4096;
        }
        const running = 2;
        const waiting = 38;
        const upload = 110_000;
    };
    const running = narrow.running;
    // A client that is stopped need not say so (RFC 9000 section 4.1).
    const silent: quic.connection.Config = .{ .streams = .{ .say_blocked = false } };
    for ([_]?*const quic.connection.Config{ null, &silent }) |config| {
        errdefer std.debug.print("a client that says it is blocked: {}\n", .{config == null});
        var r: Rig = undefined;
        try r.init(testing.allocator, narrow);
        defer r.deinit();
        // Every handler the connection may have is at a body that has begun, and as many requests as
        // the connection may have beside them bring theirs, each more than its share of the window.
        var calls: [running + narrow.waiting]Call = undefined;
        for (&calls, 0..) |*c, i| c.* = .{
            .fields = h.request("POST", "/count"),
            .upload = if (i < running) 1 else narrow.upload,
            .hold_end = i < running,
            .go = i < running,
        };
        var v = r.visit(&calls);
        defer v.deinit();
        v.config = config;
        try r.client.send(&v);
        try r.entered(running);
        r.client.change(&v, {}, struct {
            fn f(_: void, x: *Visit) void {
                for (x.calls[running..]) |*c| c.go = true;
            }
        }.f);
        // Until they have filled what there is to fill.
        const share = r.server.engine.user.config.streams.stream_data_bidi_remote;
        try testing.expect(share < narrow.upload);
        try r.client.until(&v, @as(u64, share) * narrow.waiting, struct {
            fn f(all: u64, x: *Visit) bool {
                return x.on_wire >= all;
            }
        }.f);
        r.client.change(&v, {}, struct {
            fn f(_: void, x: *Visit) void {
                for (x.calls[0..running]) |*c| {
                    c.upload = 400_000;
                    c.hold_end = false;
                }
            }
        }.f);
        // Long before `unread_timeout`, which would reject the waiting ones.
        try r.client.join(&v);
        for (&calls, 0..) |*c, i| try testing.expectEqualStrings(if (i < running) "400000 true -" else "110000 true -", c.body.items);
    }
}

test "a connection has no more handlers than it may, and its other requests wait in it" {
    const narrow = struct {
        fn f(o: *serve.Options) void {
            o.handlers.per_connection = 2;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, narrow);
    defer r.deinit();
    var calls: [5]Call = @splat(.{ .fields = h.request("GET", "/slow") });
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(2);
    // Another one is served meanwhile, and that is time enough for a third handler.
    var other = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v2 = r.visit(&other);
    defer v2.deinit();
    try r.client.run(&v2);
    try testing.expectEqual(@as(u32, 3), r.site.entered.load(.acquire));
    try testing.expectEqual(@as(usize, 0), r.server.stats().waiting);
    r.site.open.store(true, .release);
    try r.client.join(&v);
    for (&calls) |*c| try testing.expectEqualStrings("late", c.body.items);
    try testing.expectEqual(@as(u64, 6), r.server.stats().requests);
    try testing.expectEqual(@as(u64, 0), r.server.stats().rejected);
}

test "what the pool has no room for is rejected, and may be sent again" {
    const narrow = struct {
        fn f(o: *serve.Options) void {
            // The pool's own room, not the host's share of it.
            o.handlers = .{ .threads = 1, .queued = 1, .per_address = 0 };
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, narrow);
    defer r.deinit();
    var calls: [2]Call = @splat(.{ .fields = h.request("GET", "/slow") });
    calls[1].go = false;
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    // Until then the first one has the only place there is to wait.
    try r.entered(1);
    r.client.change(&v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[1].go = true;
        }
    }.f);
    try h.wait(&r, struct {
        fn f(x: *Rig) bool {
            return x.server.stats().waiting == 1;
        }
    }.f);
    for ([_]bool{ false, true }) |again| {
        var late = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v2 = r.visit(&late);
        defer v2.deinit();
        try r.client.run(&v2);
        try testing.expectEqual(@as(u64, 1), r.server.stats().rejected);
        if (again) {
            try testing.expectEqualStrings("hello", late[0].body.items);
            continue;
        }
        try testing.expectEqual(Call.End.reset, late[0].end);
        try testing.expectEqual(code.request_rejected, late[0].code);
        r.site.open.store(true, .release);
        try r.client.join(&v);
        for (&calls) |*c| try testing.expectEqualStrings("late", c.body.items);
    }
}

test "a client that gives a download up ends the handler, and its connection goes on" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{
        .{ .fields = h.request("GET", "/endless"), .reset_at = 100_000 },
        .{ .fields = h.request("GET", "/hello"), .go = false },
    };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try reached(&r.site.failed, 1);
    r.client.change(&v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[1].go = true;
        }
    }.f);
    try r.client.join(&v);
    try testing.expectEqualStrings("hello", calls[1].body.items);
    try r.empty();
}

test "a client that goes silent is forgotten, and the handler that wrote to it ends" {
    const short = struct {
        fn f(o: *serve.Options) void {
            o.connections.idle_timeout_ms = 200;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, short);
    defer r.deinit();
    // It takes nothing: the handler waits for room.
    var calls = [_]Call{ .{ .fields = h.request("GET", "/endless"), .appetite = 0 }, .{ .fields = h.request("GET", "/slow") } };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(2);
    r.client.frozen.store(true, .release);
    try reached(&r.site.failed, 1);
    try h.wait(&r, struct {
        fn f(x: *Rig) bool {
            return x.server.stats().connections == 0;
        }
    }.f);
    // The other one waits for something else, and nobody can tell it.
    // The first one may still be on its way out.
    try r.running(1);
    r.site.open.store(true, .release);
    try r.empty();
    r.client.frozen.store(false, .release);
    try r.client.join(&v);
}

test "a tunnel that is quiet for longer than the idle timeout stays, and one whose client is gone does not" {
    const short = struct {
        fn f(o: *serve.Options) void {
            o.http.websocket = true;
            o.connections.idle_timeout_ms = 200;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, short);
    defer r.deinit();
    var calls = [_]Call{.{ .fields = h.webSocket("/tunnel"), .upload = 5, .hold_end = true }};
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    const Has = struct {
        fn five(_: void, x: *Visit) bool {
            return x.calls[0].body.items.len == 5;
        }
    };
    try r.client.until(&v, {}, Has.five);
    try io.sleep(.fromMilliseconds(1200), .awake);
    try testing.expectEqual(@as(u32, 0), r.site.left.load(.acquire));
    try testing.expectEqual(@as(usize, 1), r.server.stats().connections);
    r.client.frozen.store(true, .release);
    // The PINGs of the server do not make its own silence longer.
    try reached(&r.site.failed, 1);
    try r.empty();
    r.client.frozen.store(false, .release);
    try r.client.join(&v);
    try calls[0].status("200");
}

test "tunnels and stop: one that ends within the grace ends in order, one that does not is cut off" {
    const takes = struct {
        fn f(o: *serve.Options) void {
            o.http.websocket = true;
        }
    };
    for ([_]bool{ true, false }) |ends| {
        var r: Rig = undefined;
        try r.init(testing.allocator, takes);
        defer r.deinit();
        var calls = [_]Call{.{ .fields = h.webSocket("/tunnel"), .upload = 5, .hold_end = true }};
        var v = r.visit(&calls);
        defer v.deinit();
        try r.client.send(&v);
        try r.entered(1);
        const stopper = try std.Thread.spawn(.{}, struct {
            fn run(s: *serve.Server, grace: u64) void {
                s.stop(.{ .grace_ns = grace });
            }
        }.run, .{ &r.server, @as(u64, if (ends) 20_000 else 100) * h.ms });
        try r.client.until(&v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.go_away != null or x.over();
            }
        }.f);
        if (ends) r.client.change(&v, {}, struct {
            fn f(_: void, x: *Visit) void {
                x.calls[0].hold_end = false;
            }
        }.f);
        stopper.join();
        try r.client.join(&v);
        // A handler may still be on its way out when the client has heard the end.
        try reached(&r.site.left, 1);
        try testing.expectEqual(@as(u32, @intFromBool(!ends)), r.site.failed.load(.acquire));
        if (ends) {
            try testing.expectEqual(.whole, calls[0].end);
            try testing.expectEqual(@as(usize, 6), calls[0].body.items.len);
        } else try testing.expect(calls[0].end != .whole);
    }
}

test "stop: what has begun comes to its end, new requests and new clients do not" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{ .{ .fields = h.request("GET", "/halves") }, .{ .fields = h.request("GET", "/hello"), .go = false } };
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(1);
    r.server.stop(.{ .grace_ns = 60 * std.time.ns_per_s });
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.go_away != null;
        }
    }.f);
    r.client.change(&v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[1].go = true;
        }
    }.f);
    var late = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v2 = r.visit(&late);
    defer v2.deinit();
    try r.client.run(&v2);
    try testing.expectEqual(Call.End.dropped, late[0].end);
    r.site.open.store(true, .release);
    try r.server.wait();
    try r.client.join(&v);
    try testing.expectEqual(Call.End.whole, calls[0].end);
    try testing.expectEqualStrings("first,second", calls[0].body.items);
    try testing.expectEqual(Call.End.dropped, calls[1].end);
    // Again is allowed.
    r.server.stop(.{});
    try r.server.wait();
}

test "stop during a download that has no end: at the end of the grace the connection is closed and the handler fails" {
    for ([_]u64{ 0, 100 * h.ms }) |grace| {
        var r: Rig = undefined;
        try r.init(testing.allocator, as_it_is);
        defer r.deinit();
        var calls = [_]Call{.{ .fields = h.request("GET", "/endless") }};
        var v = r.visit(&calls);
        defer v.deinit();
        try r.client.send(&v);
        try r.client.until(&v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.calls[0].body.items.len > 50_000;
            }
        }.f);
        r.server.stop(.{ .grace_ns = grace });
        try r.server.wait();
        try testing.expectEqual(@as(u32, 1), r.site.failed.load(.acquire));
        try testing.expectEqual(@as(u32, 1), r.site.left.load(.acquire));
        try r.client.join(&v);
        try testing.expect(calls[0].end != .whole);
        // H3_NO_ERROR.
        try testing.expectEqual(@as(?@TypeOf(v.closed.?), .{ .application = code.no_error }), v.closed);
    }
}

/// Keeps what is freed until the end, overwritten, and finds out whether somebody wrote there since.
const Graveyard = struct {
    under: Allocator = testing.allocator,
    lock: std.Io.Mutex = .init,
    dead: std.ArrayList(Block) = .empty,

    const Block = struct { bytes: []u8, alignment: std.mem.Alignment };

    fn allocator(g: *Graveyard) Allocator {
        return .{ .ptr = g, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const g: *Graveyard = @ptrCast(@alignCast(ctx));
        return g.under.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const g: *Graveyard = @ptrCast(@alignCast(ctx));
        return g.under.rawResize(m, a, len, ra);
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, _: usize) void {
        const g: *Graveyard = @ptrCast(@alignCast(ctx));
        @memset(m, 0xdd);
        g.lock.lockUncancelable(io);
        defer g.lock.unlock(io);
        g.dead.append(testing.allocator, .{ .bytes = m, .alignment = a }) catch @panic("OOM");
    }

    fn close(g: *Graveyard) !void {
        defer g.dead.deinit(testing.allocator);
        var touched = false;
        for (g.dead.items) |b| {
            touched = touched or !std.mem.allEqual(u8, b.bytes, 0xdd);
            g.under.rawFree(b.bytes, b.alignment, @returnAddress());
        }
        if (touched) return error.WrittenAfterFree;
    }
};

/// Runs the tasks of a server on threads of its own, each of them late to end its task.
const Threads = struct {
    pool: *workerpool.WorkerPool,

    fn dispatcher(t: *Threads, with: ?std.Io) http.mux.Dispatcher {
        return .{ .ctx = t, .spawn = spawn, .io = with, .max_concurrent_handlers = 4 };
    }

    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        t.pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }
};

test "connections that die under running handlers are freed behind the last of them, and not before" {
    // The lock of a connection is a spinning one without `io`, and one that sleeps with it.
    for ([_]?std.Io{ null, io }) |with| for ([_]bool{ false, true }) |stops| {
        var yard: Graveyard = .{};
        {
            var threads: Threads = .{ .pool = try .init(testing.allocator, .{ .io = io, .n_workers = 32, .max_queued = 4096 }) };
            defer threads.pool.deinit();
            const Own = struct {
                d: http.mux.Dispatcher,
                fn f(own: @This(), o: *serve.Options) void {
                    o.http.dispatcher = own.d;
                    o.workers = 2;
                    o.connections.idle_timeout_ms = 5000;
                }
            };
            var r: Rig = undefined;
            try r.init(yard.allocator(), Own{ .d = threads.dispatcher(with) });
            defer r.deinit();
            var clients: [4]Client = undefined;
            var made: usize = 0;
            defer for (clients[0..made]) |*c| c.deinit();
            for (&clients) |*c| {
                try c.init(r.server.options.address);
                made += 1;
            }
            var calls: [32][4]Call = undefined;
            var visits: [calls.len]Visit = undefined;
            // A Debug run: one round with a pause and the last one, without.
            const rounds: usize = if (testkit.longForm("HTTP3_FUZZ")) 4 else 2;
            for (0..rounds) |round| {
                r.site.open.store(false, .release);
                const before = r.site.entered.load(.acquire);
                for (&visits, &calls, 0..) |*v, *own, i| {
                    own.* = .{
                        .{ .fields = h.request("GET", "/slow") },
                        .{ .fields = h.request("GET", "/endless"), .appetite = 20_000 },
                        .{ .fields = h.request("GET", "/hello") },
                        .{ .fields = h.request("POST", "/count"), .upload = 10_000, .hold_end = true },
                    };
                    v.* = .{ .client = &clients[i % clients.len], .remote = r.server.address(), .calls = own };
                }
                defer for (&visits) |*v| v.deinit();
                for (&visits) |*v| try v.client.send(v);
                try reached(&r.site.entered, before + 16);
                const last = stops and round == rounds - 1;
                // All of them go at once, while handlers wait, write and read.
                if (last) r.server.stop(.{ .grace_ns = 0 }) else for (&visits) |*v| v.client.change(v, {}, struct {
                    fn f(_: void, x: *Visit) void {
                        for (x.calls) |*c| {
                            c.end = .dropped;
                            c.sent_end = true;
                        }
                    }
                }.f);
                if (round % 2 == 0) io.sleep(.fromMilliseconds(5), .awake) catch {};
                r.site.open.store(true, .release);
                if (last) try r.server.wait();
                for (&visits) |*v| try v.client.join(v);
            }
            try h.wait(&r, struct {
                fn f(x: *Rig) bool {
                    if (x.site.entered.load(.acquire) != x.site.left.load(.acquire) or x.server.stats().connections != 0) return false;
                    return true;
                }
            }.f);
        }
        try yard.close();
    };
}

test "workers share the port, and each of them has connections" {
    const two = struct {
        fn f(o: *serve.Options) void {
            o.workers = 2;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, two);
    defer r.deinit();
    // Each from a port of its own, or all of them would come to one worker.
    var clients: [16]Client = undefined;
    var made: usize = 0;
    defer for (clients[0..made]) |*c| c.deinit();
    for (&clients) |*c| {
        try c.init(r.server.options.address);
        made += 1;
    }
    var calls: [clients.len][2]Call = @splat(.{ .{ .fields = h.request("GET", "/hello") }, .{ .fields = h.request("POST", "/count"), .upload = 100_000 } });
    var visits: [clients.len]Visit = undefined;
    for (&visits, &calls, &clients) |*v, *own, *c| v.* = .{ .client = c, .remote = r.server.address(), .calls = own };
    defer for (&visits) |*v| v.deinit();
    for (&visits) |*v| try v.client.send(v);
    for (&visits) |*v| try v.client.join(v);
    for (&calls) |*own| {
        try testing.expectEqualStrings("hello", own[0].body.items);
        try testing.expectEqualStrings("100000 true -", own[1].body.items);
    }
    // One in 32768 that all came to the same.
    for (r.server.engine.user.apps) |*a| try testing.expect(a.opened.load(.acquire) != 0);
    try testing.expectEqual(@as(u64, 32), r.server.stats().requests);
}

test "early data: safe requests are served, others get 425, and a ticket brings it once at whichever worker" {
    var t: Tickets = undefined;
    try t.init();
    const Own = struct {
        tls: *const tlsserver.Config,
        early: bool,
        fn f(own: @This(), o: *serve.Options) void {
            o.tls = own.tls;
            o.workers = 2;
            if (own.early) o.early_data = .{};
        }
    };
    for ([_]bool{ true, false }) |early| {
        var r: Rig = undefined;
        try r.init(testing.allocator, Own{ .tls = &t.tls, .early = early });
        defer r.deinit();
        var kept = [_]tlsclient.Client.ClientSession{.{}};
        var cache: tlsclient.Client.SessionCache = .init(&kept, null);
        defer cache.deinit();
        var tls = h.client_tls;
        tls.session_cache = &cache;
        tls.early_data = true;
        for (0..2) |round| {
            var calls = [_]Call{
                .{ .fields = h.request("GET", "/hello") },
                .{ .fields = h.request("QUERY", "/count"), .upload = 1000 },
                .{ .fields = h.request("POST", "/count"), .upload = 1000 },
                .{ .fields = h.request("HEAD", "/hello") },
            };
            var v = r.visit(&calls);
            defer v.deinit();
            v.tls = &tls;
            v.kept = &kept[0];
            try r.client.run(&v);
            const was_early = early and round == 1;
            try testing.expectEqual(round == 1, v.resumed);
            try testing.expectEqual(was_early, v.early);
            try calls[0].status("200");
            try testing.expectEqualStrings("hello", calls[0].body.items);
            try testing.expectEqualStrings("1000 true -", calls[1].body.items);
            try calls[3].status("200");
            if (was_early) {
                try calls[2].status("425");
                try testing.expectEqual(@as(u32, 3), r.site.early.load(.acquire));
            } else {
                try testing.expectEqualStrings("1000 true -", calls[2].body.items);
                try testing.expectEqual(@as(u32, 0), r.site.early.load(.acquire));
            }
        }
    }
}

test "options that contradict themselves, and an address somebody has" {
    var s: serve.Server = undefined;
    const bad = [_]*const fn (*serve.Options) void{
        struct {
            fn f(o: *serve.Options) void {
                o.workers = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.workers = 257;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.connections.max = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.connections.max_memory = (1 << 20) - 1;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                const none: quic.endpoint.Ceiling.Shared = .{};
                o.http.ceiling = &none;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                const none: server.Own = .{};
                o.http.own = &none;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.handlers.threads = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.handlers.queued = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.handlers.per_connection = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.http.dispatcher = .{ .spawn = undefined, .max_concurrent_handlers = 0 };
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.http.peer = .{ .ip4 = .loopback(1) };
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.http.wake_ctx = o;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.http.wake = struct {
                    fn g(_: ?*anyopaque) void {}
                }.g;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.http.draining = &never;
            }
        }.f,
        // No address gets nothing, and none more than RFC 9000 allows.
        struct {
            fn f(o: *serve.Options) void {
                o.address_check.unproved_factor = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.address_check.unproved_factor = 4;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.engine.user.share_ns = 0;
            }
        }.f,
        struct {
            fn f(o: *serve.Options) void {
                o.engine.user.share_ns = 100 * std.time.ns_per_ms + 1;
            }
        }.f,
        // Without tickets nobody comes back.
        struct {
            fn f(o: *serve.Options) void {
                o.early_data = .{};
            }
        }.f,
        // A certificate that is none.
        struct {
            fn f(o: *serve.Options) void {
                o.tls = &broken_tls;
            }
        }.f,
    };
    for (bad, 0..) |f, i| {
        var o = h.plain(Site.handler, null);
        // With a table of tokens to give back where `init` fails after it was made: the allocator tells.
        o.remembered_tokens = 64;
        f(&o);
        testing.expectError(error.InvalidOptions, s.init(testing.allocator, io, o)) catch |err| {
            std.debug.print("case {d}\n", .{i});
            return err;
        };
    }
    var first: serve.Server = undefined;
    try h.begin(&first, testing.allocator, h.plain(Site.handler, null));
    defer first.deinit();
    try testing.expectError(error.AlreadyStarted, first.start());
    var o = h.plain(Site.handler, null);
    o.address = first.address();
    o.remembered_tokens = 64;
    try testing.expectError(error.AddressInUse, s.init(testing.allocator, io, o));
}

const never: std.atomic.Value(bool) = .init(false);
const no_key: tlsserver.CertifiedKey = .{ .chain = &.{}, .key = null };
const broken_tls: tlsserver.Config = .{ .certificate = .{ .fixed = &no_key }, .random = h.server_tls.random };

test "server: what of the transport is switched, and that all of it is on when nothing is said" {
    for ([_]bool{ true, false }) |on| {
        var site: Site = .{};
        var o = h.plain(Site.handler, &site);
        if (!on) {
            o.connections.migration = false;
            o.engine.user.gso = false;
            o.engine.user.share_ns = 1;
        }
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        const e = &s.engine.user;
        try testing.expectEqual(on, e.config.migration);
        try testing.expectEqual(@as(u64, if (on) std.time.ns_per_ms else 1), e.group.shared.share_ns);
        const w = &e.group.workers[0];
        // On: if the kernel has it, as it has for receiving since Linux 5.0.
        if (w.socket.gro or !on) try testing.expectEqual(on, w.socket.gso);
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        var calls = [_]Call{.{ .fields = h.request("GET", "/big") }};
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
        defer v.deinit();
        try c.run(&v);
        try calls[0].status("200");
    }
}

test "server: PINGs of a client do not hold off request_idle_timeout" {
    for ([_]bool{ true, false }) |on| {
        var site: Site = .{};
        var o = h.plain(Site.handler, &site);
        // Far longer than the test: only the other limit can end the connection.
        o.connections.idle_timeout_ms = 120_000;
        if (on) o.http.request_idle_timeout = 200 * h.ms;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        const pings: quic.connection.Config = .{ .keep_alive_ms = 10, .idle_timeout_ms = 120_000 };
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .config = &pings, .stay = true };
        defer v.deinit();
        try c.send(&v);
        if (on) {
            try c.join(&v);
            try testing.expect(v.go_away != null);
            try testing.expectEqual(code.no_error, v.closed.?.application);
        } else {
            try io.sleep(.fromMilliseconds(500), .awake);
            try testing.expect(!v.over());
            c.leave(&v);
            try c.join(&v);
        }
        try calls[0].status("200");
    }
}

test "a server that never started, and one that was stopped before, end" {
    var s: serve.Server = undefined;
    try s.init(testing.allocator, io, h.plain(Site.handler, null));
    s.deinit();
    try s.init(testing.allocator, io, h.plain(Site.handler, null));
    s.stop(.{});
    try s.start();
    try s.wait();
    s.deinit();
}

test "init gives back everything when memory ends" {
    var t: Tickets = undefined;
    try t.init();
    var n: usize = 0;
    while (true) : (n += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = n });
        var o = h.plain(Site.handler, null);
        o.tls = &t.tls;
        o.early_data = .{};
        o.workers = 2;
        o.handlers.threads = 2;
        var s: serve.Server = undefined;
        s.init(failing.allocator(), io, o) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        s.deinit();
        break;
    }
    try testing.expect(n > 10);
}

test "only the drivers of the engine know sockets, UDP and the endpoint of QUIC" {
    // All but `user_engine.zig` (the server's) and `client_engine.zig`: each side has one. `carrier.zig` knows the
    // connection itself, which is its purpose, and nothing of how it is driven.
    const sources = [_]struct { name: []const u8, text: []const u8 }{
        .{ .name = "carrier.zig", .text = @embedFile("carrier.zig") },
        .{ .name = "client.zig", .text = @embedFile("client.zig") },
        .{ .name = "client_pool.zig", .text = @embedFile("client_pool.zig") },
        .{ .name = "client_exchange.zig", .text = @embedFile("client_exchange.zig") },
        .{ .name = "alt_svc.zig", .text = @embedFile("alt_svc.zig") },
        .{ .name = "serve.zig", .text = @embedFile("serve.zig") },
        .{ .name = "server.zig", .text = @embedFile("server.zig") },
        .{ .name = "session.zig", .text = @embedFile("session.zig") },
        .{ .name = "transport.zig", .text = @embedFile("transport.zig") },
        .{ .name = "root.zig", .text = @embedFile("root.zig") },
        .{ .name = "datagram.zig", .text = @embedFile("datagram.zig") },
        .{ .name = "capsule.zig", .text = @embedFile("capsule.zig") },
    };
    // (HTTP datagrams of RFC 9297 are a matter of HTTP, and these files speak of them.)
    const words = [_][]const u8{ "@import(\"quicio\")", "@import(\"udpio\")", "Endpoint", "UdpSocket", "max_udp", "connection.Datagram", "packet", "quic.Connection" };
    for (sources) |source| for (words) |word| {
        if (std.mem.eql(u8, source.name, "carrier.zig") and std.mem.eql(u8, word, "quic.Connection")) continue;
        var lines = std.mem.splitScalar(u8, source.text, '\n');
        while (lines.next()) |line| {
            const at = std.mem.findPos(u8, line, 0, word) orelse continue;
            // What a comment says is free.
            if (std.mem.find(u8, line[0..at], "//") != null) continue;
            std.debug.print("{s}: {s}\n", .{ source.name, line });
            return error.SeamCrossed;
        }
    };
}

// ── what an operator graphs, and keys that survive a restart ────────────────

/// Refuses the next client while `no` is set.
const Door = struct {
    no: std.atomic.Value(bool) = .init(false),

    fn admit(ctx: ?*anyopaque, _: usize, client: *const serve.Admission.Client) serve.Admission.Verdict {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        if (d.no.load(.acquire)) return .refuse;
        return if (client.proved) .{ .accept = .{} } else .prove;
    }
};

test "server: the transport's figures count what happened, and keep what closed connections did" {
    var site: Site = .{};
    var door: Door = .{};
    var options = h.plain(Site.handler, &site);
    options.admission = .{ .ctx = &door, .admit = Door.admit };
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, options);
    defer s.deinit();
    const before = s.stats();
    try testing.expectEqual(0, before.transport.sent + before.transport.octets_received + before.transport.handshakes + before.transport.retries);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();

    var last: serve.Stats = before;
    for (1..3) |n| {
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
        defer v.deinit();
        try c.run(&v);
        try h.wait(&s, struct {
            fn f(x: *serve.Server) bool {
                return x.stats().connections == 0;
            }
        }.f);
        const now = s.stats();
        try testing.expectEqual(n, now.transport.handshakes);
        try testing.expectEqual(n, now.transport.handshakes_done);
        // One for each datagram of a ClientHello that needs more than one.
        try testing.expect(now.transport.retries > last.transport.retries);
        try testing.expect(now.transport.sent > last.transport.sent and now.transport.received > last.transport.received);
        // An Initial is padded to 1200 octets, and the answer has a certificate in it.
        try testing.expect(now.transport.octets_received - last.transport.octets_received >= 1200 and now.transport.octets_sent - last.transport.octets_sent > 500);
        last = now;
    }

    door.no.store(true, .release);
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    try c.run(&v);
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            return x.stats().transport.handshakes_refused >= 1;
        }
    }.f);
    const refused = s.stats();
    try testing.expectEqual(2, refused.transport.handshakes);
    try testing.expectEqual(0, refused.transport.bad_tokens);
}

/// Throws away what waits in the client's socket: what a server said that the client never heard.
fn lose(c: *Client) void {
    var buf: [2048]u8 = undefined;
    const fd = c.group.workers[0].socket.net.handle;
    while (std.os.linux.errno(std.os.linux.recvfrom(fd, &buf, buf.len, std.os.linux.MSG.DONTWAIT, null, null)) == .SUCCESS) {}
}

test "server: with the same host key a restarted server resets an old client at its next request, with another it cannot" {
    for ([_]bool{ true, false }) |same| {
        var site: Site = .{};
        var key: [32]u8 = @splat(0x4b);
        var options = h.plain(Site.handler, &site);
        options.host_key = &key;
        var first: serve.Server = undefined;
        try h.begin(&first, testing.allocator, options);
        var alive = true;
        defer if (alive) first.deinit();
        const address = first.address();

        // The keep-alive alone is too small to be answered by a reset, so the client asks something.
        var calls: [32]Call = @splat(.{ .fields = h.request("GET", "/hello"), .go = false });
        calls[0].go = true;
        // The idle timeout is how a client learns it without a reset: longer than the test waits where the
        // reset has to come, short where it cannot, to end the run.
        const short: u32 = if (testkit.longForm("HTTP3_FUZZ")) 10_000 else 3000;
        const asks: quic.connection.Config = .{ .keep_alive_ms = 50, .idle_timeout_ms = if (same) 60_000 else short };
        var c: Client = undefined;
        var v: Visit = .{ .client = &c, .remote = address, .calls = &calls, .config = &asks, .stay = true };
        defer v.deinit();
        try c.init(address);
        defer c.deinit();
        try c.send(&v);
        try c.until(&v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.calls[0].end == .whole;
            }
        }.f);

        // The client stands still while its server goes, and does not hear the farewell.
        c.frozen.store(true, .release);
        // A turn of its own brings it there: the keep-alive.
        try reached(&c.stood, 1);
        first.stop(.{ .grace_ns = 0 });
        try first.wait();
        first.deinit();
        alive = false;
        lose(&c);

        if (!same) key = @splat(0x4c);
        options.address = address;
        var second: serve.Server = undefined;
        try h.begin(&second, testing.allocator, options);
        defer second.deinit();
        c.frozen.store(false, .release);
        const Next = struct {
            fn ask(n: usize, x: *Visit) void {
                x.calls[n].go = true;
            }
        };
        c.change(&v, @as(usize, 1), Next.ask);
        if (same) {
            try c.join(&v);
            try testing.expectEqual(.lost, std.meta.activeTag(v.closed.?));
            // A worker writes its figures after it has sent.
            try h.wait(&second, struct {
                fn f(x: *serve.Server) bool {
                    return x.stats().transport.resets >= 1;
                }
            }.f);
        } else {
            // It is answered, and does not believe it. A datagram without the fixed bit is not (the client may leave the bit
            // out, RFC 9287, and does so every other time), and what it says again by itself comes later and later: so it asks
            // something new until it had three.
            for (2..calls.len) |n| {
                const before = second.stats().transport.resets;
                if (before >= 3) break;
                c.change(&v, n, Next.ask);
                for (0..100) |_| {
                    if (second.stats().transport.resets != before) break;
                    try io.sleep(.fromMilliseconds(1), .awake);
                }
            }
            try testing.expect(second.stats().transport.resets >= 3);
            try testing.expectEqual(.open, v.state.load(.acquire));
            try c.join(&v);
        }
    }
}

test "server: with the same host key a restarted server takes the token of before, with another it does not" {
    var site: Site = .{};
    var key: [32]u8 = @splat(0x4b);
    var options = h.plain(Site.handler, &site);
    options.host_key = &key;
    // What each server remembers of tokens is its own: a token that the one before gave out is taken, and is no first use.
    options.remembered_tokens = 64;
    var token: [128]u8 = undefined;
    var token_len: usize = 0;
    var address = options.address;
    var c: Client = undefined;
    var began = false;
    defer if (began) c.deinit();
    for ([_]enum { first, same, other }{ .first, .same, .other }) |run| {
        if (run == .other) key = @splat(0x4c);
        options.address = address;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, options);
        defer s.deinit();
        address = s.address();
        if (!began) {
            try c.init(address);
            began = true;
        }
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = address, .calls = &calls, .token = token[0..token_len], .stay = run == .first };
        defer v.deinit();
        try c.send(&v);
        if (run == .first) {
            try c.until(&v, &c, struct {
                fn f(x: *Client, _: *Visit) bool {
                    return x.token_len.load(.acquire) != 0;
                }
            }.f);
            token_len = c.token_len.load(.acquire);
            @memcpy(token[0..token_len], c.token[0..token_len]);
            c.leave(&v);
        }
        try c.join(&v);
        try testing.expectEqual(.whole, calls[0].end);
        try testing.expectEqual(@as(u64, @intFromBool(run == .same)), s.stats().transport.token_handshakes);
        try testing.expectEqual(@as(u64, 0), s.stats().transport.fresh_tokens);
        s.stop(.{ .grace_ns = 0 });
        try s.wait();
    }
}

test "server: with a token file the first use of a token of before a restart proves its client's address, once, whichever server sees it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var site: Site = .{};
    const key: [32]u8 = @splat(0x4b);
    var options = h.plain(Site.handler, &site);
    options.host_key = &key;
    options.remembered_tokens = 64;
    options.remembered_tokens_file = .{ .dir = tmp.dir, .name = "tokens" };
    var token: [128]u8 = undefined;
    var token_len: usize = 0;
    var address = options.address;
    var c: Client = undefined;
    var began = false;
    defer if (began) c.deinit();
    // The first gives the token out, the second sees it for the first time, the third for the second time.
    for ([_]enum { gives, first_use, used }{ .gives, .first_use, .used }) |run| {
        options.address = address;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, options);
        defer s.deinit();
        address = s.address();
        if (!began) {
            try c.init(address);
            began = true;
        }
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = address, .calls = &calls, .token = token[0..token_len], .stay = run == .gives };
        defer v.deinit();
        try c.send(&v);
        if (run == .gives) {
            try c.until(&v, &c, struct {
                fn f(x: *Client, _: *Visit) bool {
                    return x.token_len.load(.acquire) != 0;
                }
            }.f);
            token_len = c.token_len.load(.acquire);
            @memcpy(token[0..token_len], c.token[0..token_len]);
            c.leave(&v);
        }
        try c.join(&v);
        try testing.expectEqual(.whole, calls[0].end);
        try testing.expectEqual(@as(u64, @intFromBool(run != .gives)), s.stats().transport.token_handshakes);
        try testing.expectEqual(@as(u64, @intFromBool(run == .first_use)), s.stats().transport.fresh_tokens);
        s.stop(.{ .grace_ns = 0 });
        try s.wait();
    }

    // Without the key that makes a token of before good, or without a size for a table that is made, the file is a mistake.
    var s: serve.Server = undefined;
    options.address = address;
    options.host_key = null;
    try testing.expectError(error.InvalidOptions, h.begin(&s, testing.allocator, options));
    options.host_key = &key;
    options.remembered_tokens = 0;
    try testing.expectError(error.InvalidOptions, h.begin(&s, testing.allocator, options));
    // And a file that is something else is left alone.
    options.remembered_tokens = 64;
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "notes", .data = "not a table" });
    options.remembered_tokens_file = .{ .dir = tmp.dir, .name = "notes" };
    try testing.expectError(error.InvalidOptions, h.begin(&s, testing.allocator, options));
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("not a table", try tmp.dir.readFile(testing.io, "notes", &buf));
}

test "harness: a visit that stands still says how its connection, the client's worker and the server stand, and does not wait for a lock that is held" {
    var r: Rig = undefined;
    try r.init(testing.allocator, as_it_is);
    defer r.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v = r.visit(&calls);
    v.stay = true;
    defer v.deinit();
    var text: [4096]u8 = undefined;

    // Before it was sent: no turn, and nothing that is not there is read.
    var before: std.Io.Writer = .fixed(&text);
    try r.client.report(&v, &before);
    try testing.expect(std.mem.find(u8, before.buffered(), "stuck: visit waiting, its link none, closed no, 0 octets of streams out, frozen false, calls: open\n") != null);
    try testing.expect(std.mem.find(u8, before.buffered(), "stuck: its connection had no turn\n") != null);
    try testing.expect(std.mem.find(u8, before.buffered(), "stuck: the server: 0 connections now of 0 opened, 0 requests,") != null);

    try r.client.send(&v);
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.calls[0].end == .whole;
        }
    }.f);
    // Open, its call answered: the turns and packets of its connection, and that it waits for a time or for none.
    var open: std.Io.Writer = .fixed(&text);
    try r.client.report(&v, &open);
    try testing.expect(std.mem.find(u8, open.buffered(), "stuck: visit open, its link there, closed no, ") != null);
    try testing.expect(std.mem.find(u8, open.buffered(), "calls: whole\n") != null);
    try testing.expect(std.mem.find(u8, open.buffered(), "stuck: its connection after ") != null);
    try testing.expect(std.mem.find(u8, open.buffered(), "stuck: its connection after 0 turns") == null);
    try testing.expect(std.mem.find(u8, open.buffered(), "packets 0 sent, 0 received") == null);
    try testing.expect(std.mem.find(u8, open.buffered(), "it asked ") != null);
    try testing.expect(std.mem.find(u8, open.buffered(), "stuck: the server: 1 connections now of 1 opened, 1 requests, 0 rejected,") != null);
    try testing.expect(std.mem.find(u8, open.buffered(), "the client's lock is held") == null);

    // With the lock held by somebody who does not give it back, which is one way to stand still: it says so and ends.
    r.client.lock.lockUncancelable(h.io);
    var held: std.Io.Writer = .fixed(&text);
    const said = r.client.report(&v, &held);
    r.client.lock.unlock(h.io);
    try said;
    try testing.expect(std.mem.startsWith(u8, held.buffered(), "stuck: the client's lock is held; the visit is read without it\nstuck: visit open,"));

    r.client.leave(&v);
    try r.client.join(&v);
}

test "server: a client that finds no place shows in the figures" {
    var site: Site = .{};
    var options = h.plain(Site.handler, &site);
    options.connections.max = 1;
    options.workers = 1;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, options);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var first = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &first, .stay = true };
    defer v.deinit();
    try c.send(&v);
    try c.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.calls[0].end == .whole;
        }
    }.f);
    var other: Client = undefined;
    try other.init(s.address());
    defer other.deinit();
    var second = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    const asks: quic.connection.Config = .{ .handshake_timeout_ms = 2000 };
    var late: Visit = .{ .client = &other, .remote = s.address(), .calls = &second, .config = &asks };
    defer late.deinit();
    const before = s.stats();
    try other.run(&late);
    const after = s.stats();
    c.leave(&v);
    try c.join(&v);
    // Not refused: it was told nothing.
    try testing.expectEqual(before.transport.handshakes_refused, after.transport.handshakes_refused);
    try testing.expect(after.transport.no_room > before.transport.no_room);
}

test "server: one address that sends junk without end has its share of the stateless resets, and the figures say so" {
    var site: Site = .{};
    var options = h.plain(Site.handler, &site);
    options.workers = 1;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, options);
    defer s.deinit();
    const junk = (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch |err|
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer junk.close(io);
    const to = s.address();
    // Short packets for connections nobody has, ten every 10 ms for a third of a second. The worker has a
    // hundred resets a second, ten of them at once, so about one for each round; the address has 25 at once
    // and 25 more in a second, which is fewer than the rounds bring. On a machine that is slow the rounds are
    // further apart and bring more resets each, and the address still asks for more than its quarter.
    const orphan: [100]u8 = @splat(0x41);
    for (0..30) |_| {
        for (0..10) |_| try junk.send(io, &to, &orphan);
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            return x.stats().transport.unsaid_address >= 1;
        }
    }.f);
    const t = s.stats().transport;
    // Its share was used up before anything was counted against it.
    try testing.expect(t.resets >= 25);
    try testing.expect(t.unsaid >= t.unsaid_address);
    try testing.expect(t.resets + t.unsaid <= 300);
}
