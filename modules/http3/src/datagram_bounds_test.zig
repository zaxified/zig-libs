// SPDX-License-Identifier: MIT
//! Bounds and ends of HTTP datagrams, and `DetachedEvent.room`: what a hostile or a hurried peer meets.
const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const serve = @import("serve.zig");
const server = @import("server.zig");
const session = @import("session.zig");
const client = @import("client.zig");
const datagram = @import("datagram.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const rigs = @import("server_harness.zig");
const bound = @import("session_bound_test.zig");
const h = @import("serve_harness.zig");
const find = @import("client_find_test.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Rig = rigs.Rig;
const Field = harness.Field;
const field = harness.field;
const StreamId = harness.StreamId;
const gpa = testing.allocator;
const io = testing.io;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

const chat_fields = [_]Field{ field(":method", "CONNECT"), field(":protocol", "chat"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/c") };

// ── B: what a hostile client can do ─────────────────────────────────────────

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

const Count = struct {
    ran: std.atomic.Value(u32) = .init(0),
    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const c: *Count = @ptrCast(@alignCast(req.context.?));
        if (req.connect_protocol) |name| {
            try rw.upgrade(name);
            _ = c.ran.fetchAdd(1, .release);
            _ = try req.upgraded(rw).?.reader.discardRemaining();
            return;
        }
        _ = c.ran.fetchAdd(1, .release);
        _ = try req.reader().discardRemaining();
    }
};

test "a request killed by a stray datagram counts as a cancellation, as every other one" {
    var ws = chat_fields;
    ws[1].value = "websocket";
    for ([_]enum { cancel, upload, web_socket }{ .cancel, .upload, .web_socket }) |how| {
        var c: Count = .{};
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = .{ .handler = Count.handler, .context = &c, .websocket = true, .datagrams = .{}, .stream_request = always }, .threads = true, .max_handlers = 64 });
        defer r.deinit();
        try r.run();
        var sent: u32 = 0;
        for (0..2000) |i| {
            const id = r.request(if (how == .web_socket) &ws else &harness.post, false) catch break;
            sent += 1;
            // The server sees the head and starts the handler.
            r.until(&c.ran, sent) catch break;
            var buf: [8]u8 = undefined;
            const n = try quic.varint.write(&buf, @intCast(i));
            const list = [1][]const u8{buf[0..n]};
            if (how == .cancel) r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled) else r.h.t(.server).datagrams_in = &list;
            for (0..4) |_| _ = try r.turn();
            if (r.h.end(.client).closed != null or r.conn.left) break;
        }
        try testing.expect(r.conn.left);
        try testing.expectEqual(code.excessive_load, r.conn.session.sent_code.?);
    }
}

fn idle(_: *Request, _: *ResponseWriter) anyerror!void {}

test "datagrams of requests that wait for a handler are bounded for the connection" {
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{
        .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{} },
        .max_handlers = 1,
    });
    defer r.deinit();
    r.auto = false;
    try r.run();
    var ids: [100]StreamId = undefined;
    for (&ids) |*id| id.* = try r.request(&chat_fields, false);
    try r.run();
    for (0..ids.len) |i| {
        var one: [2048]u8 = @splat('x');
        const n = try quic.varint.write(&one, @intCast(i));
        const list: [40][]const u8 = @splat(one[0 .. n + 2000]);
        r.h.t(.server).datagrams_in = &list;
        for (0..3) |_| _ = try r.turn();
    }
    var octets: usize = 0;
    var streams: u32 = 0;
    for (r.conn.outs.items) |o| if (o.dg) |d| {
        octets += d.in.octets;
        streams += 1;
    };
    try testing.expect(streams > 1);
    try testing.expect(octets <= 1024 * 1024);
    // Of one that no handler has begun only a few are kept.
    for (r.conn.outs.items[1..]) |o| if (o.dg) |d| try testing.expect(d.in.len() <= 4);
}

// ── B: the end of a request ─────────────────────────────────────────────────

const Last = struct {
    server: *serve.Server,
    pause_ms: u32 = 0,
    side: enum { server, client },
    count: u32 = 5,

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const name = req.connect_protocol orelse return find.Origin.answer(req, rw);
        const l: *Last = @ptrCast(@alignCast(req.context.?));
        try rw.upgrade(name);
        const up = req.upgraded(rw).?;
        const d = l.server.datagrams(req).?;
        switch (l.side) {
            .server => {
                try up.writer.writeAll("go");
                try up.writer.flush();
                for (0..l.count) |_| {
                    while (true) {
                        d.send("last") catch |err| {
                            if (err != error.QueueFull) return err;
                            try io.sleep(.fromMilliseconds(1), .awake);
                            continue;
                        };
                        break;
                    }
                }
                if (l.pause_ms != 0) try io.sleep(.fromMilliseconds(l.pause_ms), .awake);
            },
            .client => {
                try up.writer.writeAll("go");
                try up.writer.flush();
                var n: u32 = 0;
                var buf: [1500]u8 = undefined;
                while (try d.receive(&buf)) |_| n += 1;
                try up.writer.print("{d:0>4}", .{n});
                try up.writer.flush();
            },
        }
    }
};

fn last(l: *Last, queue: u16) !u32 {
    var o: find.Origin = undefined;
    var options = find.patient;
    options.datagrams = .{ .queue = queue };
    try o.init(options, .{ .http2 = .alpn() }, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    l.server = &s;
    var served = h.plain(Last.handler, l);
    served.http.connect_protocols = &.{"chat"};
    served.http.datagrams = .{};
    try h.begin(&s, gpa, served);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.address().getPort()});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    var url_buf: [96]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
    var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    var up = res.upgraded().?;
    const d = o.h3.datagrams(&res).?;
    try testing.expectEqualStrings("go", try up.reader().take(2));
    var n: u32 = 0;
    switch (l.side) {
        .server => {
            var buf: [1500]u8 = undefined;
            while (try d.receive(&buf)) |_| n += 1;
        },
        .client => {
            for (0..l.count) |_| try d.send("last");
            if (l.pause_ms != 0) try io.sleep(.fromMilliseconds(l.pause_ms), .awake);
            // The end of our side only.
            const t = res.conn.synthetic_tunnel.?;
            t.end(t.ctx);
            n = try std.fmt.parseInt(u32, try up.reader().take(4), 10);
        },
    }
    _ = up.finish(10_000);
    return n;
}

test "datagrams sent just before the end of the response arrive" {
    var got: u32 = 0;
    for (0..20) |_| {
        var l: Last = .{ .server = undefined, .side = .server };
        got += try last(&l, 32);
    }
    // A datagram may be lost; over the loopback hardly one is.
    try testing.expect(got >= 95);
}

test "datagrams sent just before the end of the request arrive" {
    var got: u32 = 0;
    for (0..20) |_| {
        var l: Last = .{ .server = undefined, .side = .client };
        got += try last(&l, 32);
    }
    try testing.expect(got >= 95);
}

// As `SPEC.md` ("What a driver has to do") says it: `abandon`, then `deinit`.
test "datagrams nobody read are freed when a driver gives the connection up" {
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{} } });
    r.auto = false;
    try r.run();
    _ = try r.request(&chat_fields, false);
    try r.run();
    const list = [1][]const u8{"\x00one"};
    r.h.t(.server).datagrams_in = &list;
    for (0..3) |_| _ = try r.turn();
    r.conn.abandon();
    r.deinit();
}

test "datagrams nobody has read go when the connection is past its allowance" {
    const Shared = @import("quic").endpoint.Ceiling.Shared;
    var shared: Shared = .{};
    var own: std.atomic.Value(usize) = .init(1000);
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{}, .ceiling = &shared, .own = &own } });
    defer r.deinit();
    r.auto = false;
    try r.run();
    shared.allowance.store(100_000, .monotonic);
    _ = try r.request(&chat_fields, false);
    try r.run();
    const list = [_][]const u8{ "\x00one", "\x00two" };
    r.h.t(.server).datagrams_in = &list;
    for (0..3) |_| _ = try r.turn();
    try testing.expectEqual(@as(u64, 6), r.conn.queued().unread);
    try testing.expectEqual(@as(u64, 6), r.conn.queued().spare);
    shared.allowance.store(500, .monotonic);
    try r.run();
    try testing.expectEqual(@as(u64, 0), r.conn.queued().unread);
}

const Hold = struct {
    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const name = req.connect_protocol orelse return find.Origin.answer(req, rw);
        try rw.upgrade(name);
        const up = req.upgraded(rw).?;
        _ = up.reader.discardRemaining() catch return;
    }
};

fn waitOne(d: datagram.Datagrams) datagram.ReceiveError!bool {
    var buf: [100]u8 = undefined;
    return try d.receive(&buf) != null;
}

test "a wait for a datagram ends with the connection, or when it is canceled" {
    for ([_]enum { cancel, stop }{ .cancel, .stop }) |how| {
        var o: find.Origin = undefined;
        var options = find.patient;
        options.datagrams = .{};
        try o.init(options, .{ .http2 = .alpn() }, .{});
        defer o.deinit();
        var s: serve.Server = undefined;
        var served = h.plain(Hold.handler, &o);
        served.http.connect_protocols = &.{"chat"};
        served.http.datagrams = .{};
        try h.begin(&s, gpa, served);
        var alive = true;
        defer if (alive) s.deinit();
        o.says("h3=\":{d}\"", .{s.address().getPort()});
        o.h3.learn(try .parse(o.url("localhost")), o.alt);
        var url_buf: [96]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
        var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
        defer res.deinit();
        const d = o.h3.datagrams(&res).?;
        var wait = try io.concurrent(waitOne, .{d});
        try io.sleep(.fromMilliseconds(100), .awake);
        const got = switch (how) {
            .cancel => wait.cancel(io),
            .stop => blk: {
                s.deinit();
                alive = false;
                break :blk wait.await(io);
            },
        };
        if (how == .cancel) try testing.expectError(error.Canceled, got) else try testing.expectError(error.Closed, got);
        try testing.expect(how == .cancel or d.send("x") == error.Closed);
    }
}

// ── C: room ─────────────────────────────────────────────────────────────────

const Feeds = struct {
    d: ?http.mux.Detached = null,
    list: [16]One = @splat(.{}),
    n: usize = 0,
    bad: ?[]const u8 = null,
    rooms: u32 = 0,
    refusals: u32 = 0,
    /// Pushes again inside the hook.
    eager: bool = false,

    const One = struct { id: u62 = 0, gone: bool = false, closed: bool = false, wants: u32 = 0 };

    fn handler(_: *Request, rw: *ResponseWriter) anyerror!void {
        try rw.writeAll(": open\n\n");
        rw.detach();
    }

    fn on(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const f: *Feeds = @ptrCast(@alignCast(ctx.?));
        f.d = d;
        switch (e) {
            .open => |id| {
                f.list[f.n] = .{ .id = id };
                f.n += 1;
            },
            .gone => |id| {
                const o = f.of(id);
                if (o.gone) f.bad = "gone twice";
                o.gone = true;
            },
            .room => |id| {
                const o = f.of(id);
                f.rooms += 1;
                if (o.gone) f.bad = "room after gone";
                if (o.wants == 0) f.bad = "room without a refusal";
                const n = o.wants;
                o.wants = 0;
                if (d.writable(id) < n) f.bad = "room, and there is none";
                if (f.eager) f.push(o, n);
            },
        }
    }

    fn of(f: *Feeds, id: u62) *One {
        for (f.list[0..f.n]) |*o| if (o.id == id) return o;
        unreachable;
    }

    const octets: [64 * 1024]u8 = @splat('p');

    fn push(f: *Feeds, o: *One, n: u32) void {
        f.d.?.push(o.id, octets[0..n]) catch |err| switch (err) {
            error.WouldBlock => {
                f.refusals += 1;
                o.wants = n;
            },
            error.StreamGone => {},
            error.Overloaded => f.bad = "overloaded",
        };
        f.d.?.flush() catch {};
    }
};

fn roomSeed(comptime T: type, seed: u64, totals: *[2]u64) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const rnd = prng.random();
    var f: Feeds = .{ .eager = rnd.boolean() };
    const per: u32 = rnd.intRangeAtMost(u32, 1, 16) * 1024;
    const all: u32 = @max(per, rnd.intRangeAtMost(u32, 1, 32) * 1024);
    var r: Rig(T) = undefined;
    try r.init(.{
        .options = .{ .handler = Feeds.handler, .on_detached = Feeds.on, .on_detached_ctx = &f, .max_staged_stream = per, .max_staged = all, .write_timeout = 0, .delivery_timeout = 0 },
        .client = .{ .stuck_reader = 0 },
        .config = .{ .stream_buffer = rnd.intRangeAtMost(u32, 1, 16) * 1024, .connection_buffer = rnd.intRangeAtMost(u32, 8, 32) * 1024 },
        .seed = seed,
    });
    defer r.deinit();
    const many = rnd.intRangeAtMost(usize, 1, 6);
    for (0..many) |_| _ = try r.request(&harness.get, true);
    try r.run();
    if (f.n != many) return error.NotOpen;
    r.h.end(.client).read = false;
    for (0..rnd.intRangeAtMost(u32, 20, 300)) |_| {
        const o = &f.list[rnd.uintLessThan(usize, many)];
        switch (rnd.uintLessThan(u8, 20)) {
            0...11 => if (o.wants == 0 and !o.gone) f.push(o, rnd.intRangeAtMost(u32, 0, per)),
            12 => r.h.end(.client).read = rnd.boolean(),
            13 => if (rnd.uintLessThan(u8, 6) == 0) {
                f.d.?.close(o.id);
                f.d.?.flush() catch {};
            },
            14 => if (rnd.uintLessThan(u8, 6) == 0) r.h.ses(.client).abort(r.h.t(.client), @fromBackingInt(o.id), code.request_cancelled),
            else => for (0..rnd.intRangeAtMost(u32, 1, 5)) |_| {
                _ = try r.turn();
            },
        }
        if (f.bad != null) return error.RoomBroken;
    }
    // The client reads all it was sent.
    f.eager = false;
    r.h.end(.client).read = true;
    r.h.end(.client).slow = 1 << 20;
    for (0..50) |_| {
        try r.run();
    }
    if (f.bad != null) return error.RoomBroken;
    for (f.list[0..many]) |*o| if (o.wants != 0 and !o.gone) return error.RoomLost;
    if (f.rooms > f.refusals) return error.RoomTooOften;
    totals[0] += f.rooms;
    totals[1] += f.refusals;
}

test "every push that would block is answered by room once, over both transports" {
    inline for (rigs.both) |T| {
        var totals: [2]u64 = @splat(0);
        const start = std.Io.Clock.awake.now(io);
        var seeds: u64 = 0;
        // 106 is one where a write inside `Session.next` finds the peer's stop first.
        while (seeds <= 106 or start.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000) : (seeds += 1) try roomSeed(T, seeds, &totals);
        try testing.expect(totals[0] > 100);
    }
}

fn roomRig(r: *Rig(StreamsTransport), f: *Feeds, per: u32, all: u32) !void {
    try r.init(.{
        .options = .{ .handler = Feeds.handler, .on_detached = Feeds.on, .on_detached_ctx = f, .max_staged_stream = per, .max_staged = all },
        .config = .{ .stream_buffer = 1 << 20, .connection_buffer = 4 << 20 },
    });
    errdefer r.deinit();
    _ = try r.request(&harness.get, true);
    try r.run();
    try testing.expectEqual(1, f.n);
}

test "a push that there can never be room for is Overloaded, not WouldBlock" {
    var f: Feeds = .{};
    var r: Rig(StreamsTransport) = undefined;
    try roomRig(&r, &f, 64 * 1024, 16 * 1024);
    defer r.deinit();
    try testing.expectError(error.Overloaded, f.d.?.push(f.list[0].id, Feeds.octets[0 .. 20 * 1024]));
    try f.d.?.push(f.list[0].id, Feeds.octets[0 .. 16 * 1024]);
}

test "options: the largest datagram is within the queue's octets, and a queue of none is refused" {
    for ([_]bool{ true, false }) |good| {
        var o: find.Origin = undefined;
        var options = find.patient;
        options.datagrams = .{ .octets = 100, .queue = if (good) 32 else 0 };
        if (!good) {
            try testing.expectError(error.InvalidOptions, o.init(options, .{ .http2 = .alpn() }, .{}));
            var s: serve.Server = undefined;
            var served = h.plain(Hold.handler, null);
            served.http.datagrams = .{ .queue = 0 };
            try testing.expectError(error.InvalidOptions, s.init(gpa, io, served));
            continue;
        }
        try o.init(options, .{ .http2 = .alpn() }, .{});
        defer o.deinit();
        var s: serve.Server = undefined;
        var served = h.plain(Hold.handler, &o);
        served.http.connect_protocols = &.{"chat"};
        served.http.datagrams = .{};
        try h.begin(&s, gpa, served);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.address().getPort()});
        o.h3.learn(try .parse(o.url("localhost")), o.alt);
        var url_buf: [96]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
        var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
        defer res.deinit();
        const d = o.h3.datagrams(&res).?;
        try testing.expectEqual(100, d.maxSize().?);
        const long: [101]u8 = @splat('x');
        try testing.expectError(error.TooLarge, d.send(&long));
        try d.send(long[0..100]);
    }
}
