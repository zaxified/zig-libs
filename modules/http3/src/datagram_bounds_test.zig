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
    var own: server.Own = .init(1000);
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

test "under a ceiling a connection that is over keeps a few of the datagrams nobody has read, whoever closed it, and without one all" {
    // 4096 octets stay: of 1000 each and what each costs three fit, of 960 four exactly.
    const Size = struct { octets: usize, kept: u64, first: u8 };
    for ([_]Size{ .{ .octets = 1000, .kept = 3, .first = 37 }, .{ .octets = 960, .kept = 4, .first = 36 } }) |size| for ([_]enum { client, server }{ .client, .server }) |who| for ([_]bool{ true, false }) |bounded| {
        const Shared = @import("quic").endpoint.Ceiling.Shared;
        var shared: Shared = .{};
        shared.allowance.store(1 << 20, .monotonic);
        var own: server.Own = .init(1000);
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{}, .ceiling = if (bounded) &shared else null, .own = if (bounded) &own else null } });
        defer r.deinit();
        // The handler stands: it does not run before the end.
        r.auto = false;
        try r.run();
        const id = try r.request(&chat_fields, false);
        try r.run();
        var bytes: [40][1001]u8 = undefined;
        var list: [40][]const u8 = undefined;
        for (&bytes, &list, 0..) |*b, *x, i| {
            b.* = @splat(@intCast(i));
            b[0] = 0;
            x.* = b[0 .. size.octets + 1];
        }
        // One turn takes what a handler may find waiting; more turns, more of them.
        for (0..4) |i| {
            r.h.t(.server).datagrams_in = list[i * 10 ..][0..10];
            for (0..3) |_| _ = try r.turn();
        }
        const full = r.conn.queued().unread;
        try testing.expect(full >= 30 * size.octets);
        switch (who) {
            .client => r.h.ses(.client).close(r.h.t(.client), code.no_error),
            .server => r.conn.close(r.h.t(.server), code.excessive_load),
        }
        try r.run();
        try testing.expect(r.conn.left);
        if (!bounded) {
            try testing.expectEqual(full, r.conn.queued().unread);
            continue;
        }
        // The newest.
        try testing.expectEqual(size.kept * size.octets, r.conn.queued().unread);
        try testing.expectEqual(size.first, r.conn.find(@backingInt(id)).?.dg.?.in.front().?[0]);
    };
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

test "every open stream has room for 4 KiB whatever the others hold, or for its most if that is less" {
    for ([_]u32{ 16 * 1024, 3000 }) |per| {
        var f: Feeds = .{};
        var r: Rig(StreamsTransport) = undefined;
        // For the shorter ones there is less for all together than one of them may have.
        try roomRig(&r, &f, per, if (per == 3000) 1000 else per);
        defer r.deinit();
        _ = try r.request(&harness.get, true);
        try r.run();
        const share = @min(per, server.min_share);
        const d = f.d.?;
        if (per != 3000) try d.push(f.list[0].id, Feeds.octets[0..per]);
        try testing.expectEqual(share, d.writable(f.list[1].id));
        try d.push(f.list[1].id, Feeds.octets[0..share]);
        try testing.expectError(error.WouldBlock, d.push(f.list[1].id, "x"));
    }
}

test "room is told once, for exactly what was refused, and to nobody who was not" {
    var f: Feeds = .{};
    var r: Rig(StreamsTransport) = undefined;
    try roomRig(&r, &f, 5000, 1 << 20);
    defer r.deinit();
    const o = &f.list[0];
    f.push(o, 4000);
    try r.run();
    try testing.expectEqual(@as(u32, 0), f.rooms);
    f.push(o, 4000);
    // As much as there will ever be room for.
    f.push(o, 5000);
    try testing.expectEqual(@as(u32, 1), f.refusals);
    for (0..3) |_| try r.run();
    try testing.expectEqual(null, f.bad);
    try testing.expectEqual(@as(u32, 1), f.rooms);
    f.push(o, 5000);
    try testing.expectEqual(@as(u32, 1), f.refusals);
    for (0..3) |_| try r.run();
    try testing.expectEqual(null, f.bad);
    try testing.expectEqual(@as(u32, 1), f.rooms);
}

test "a push that goes after all takes back what one refused before it had asked for" {
    var shared: quic.endpoint.Ceiling.Shared = .{};
    shared.allowance.store(40_000, .monotonic);
    var f: Feeds = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = .{ .handler = Feeds.handler, .on_detached = Feeds.on, .on_detached_ctx = &f, .ceiling = &shared } });
    defer r.deinit();
    for (0..2) |_| _ = try r.request(&harness.get, true);
    try r.run();
    // A quarter of the allowance each. The other one asks for less than what goes in the end.
    for (f.list[0..2], [_]u32{ 20_000, 30_000 }) |*o, n| {
        f.push(o, 1);
        f.push(o, n);
    }
    try testing.expectEqual(@as(u32, 2), f.refusals);
    shared.allowance.store(1 << 30, .monotonic);
    for (f.list[0..2]) |*o| try f.d.?.push(o.id, Feeds.octets[0..20_000]);
    for (0..3) |_| try r.run();
    // Only the one whose octets are still to come is told.
    try testing.expectEqual(@as(u32, 1), f.rooms);
    try testing.expectEqual(@as(u32, 0), f.list[1].wants);
    try testing.expectEqual(@as(u32, 20_000), f.list[0].wants);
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

test "options: a connection that may hold no datagram and an unproved client allowed more than three times are refused" {
    for ([_]bool{ false, true }) |factor| {
        var s: serve.Server = undefined;
        var served = h.plain(Hold.handler, null);
        if (factor) served.address_check.unproved_factor = 4 else served.http.datagrams = .{ .connection_octets = 0 };
        try testing.expectError(error.InvalidOptions, s.init(gpa, io, served));
    }
}

// ── D: a handler's datagrams, over a transport that says what it took ───────

/// An extended CONNECT whose handler does what the test names by the path, and says how far it got.
const Chat = struct {
    said: std.atomic.Value(u32) = .init(0),
    go: std.atomic.Value(u32) = .init(0),
    websocket_has: std.atomic.Value(bool) = .init(false),
    /// What `maxSize` said, plus one; 0 for null.
    most: std.atomic.Value(usize) = .init(0),
    /// How the last `send` ended.
    result: std.atomic.Value(u32) = .init(0),
    /// What the listener was told, each with a bar behind it.
    heard_log: [64]u8 = undefined,
    heard_len: std.atomic.Value(usize) = .init(0),

    fn step(c: *Chat) void {
        _ = c.said.fetchAdd(1, .release);
        while (c.go.load(.acquire) < c.said.load(.acquire)) std.Thread.yield() catch {};
    }

    fn outcome(c: *Chat, r: anyerror!void) void {
        c.result.store(if (r) |_| 0 else |err| @intFromError(err), .release);
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const c: *Chat = @ptrCast(@alignCast(req.context.?));
        const C = Rig(StreamsTransport).Conn;
        const ws = std.mem.eql(u8, req.connect_protocol.?, "websocket");
        if (ws) {
            c.websocket_has.store(C.datagramsOf(req) != null, .release);
            try rw.upgrade("websocket");
            return;
        }
        const d = C.datagramsOf(req).?;
        if (std.mem.eql(u8, req.path, "/early")) {
            try d.send("early");
            c.step();
        }
        try rw.upgrade(req.connect_protocol.?);
        const up = req.upgraded(rw).?;
        if (std.mem.eql(u8, req.path, "/last") or std.mem.eql(u8, req.path, "/bare")) {
            if (std.mem.eql(u8, req.path, "/last")) {
                try up.writer.writeAll("go");
                try up.writer.flush();
            }
            try d.send("last");
            return;
        }
        try up.writer.writeAll("go");
        try up.writer.flush();
        c.step();
        if (std.mem.eql(u8, req.path, "/two")) {
            try d.send("one");
            try d.send("two");
            c.step();
        } else if (std.mem.eql(u8, req.path, "/sizes")) {
            const most = d.maxSize();
            c.most.store(if (most) |m| m + 1 else 0, .release);
            const long: [64]u8 = @splat('x');
            if (most) |m| {
                c.outcome(d.send(long[0 .. m + 1]));
                c.step();
                c.outcome(d.send(long[0..m]));
            } else c.outcome(d.send("x"));
            c.step();
        } else if (std.mem.eql(u8, req.path, "/read")) {
            var buf: [64]u8 = undefined;
            _ = try d.receive(&buf);
            c.step();
        } else if (std.mem.eql(u8, req.path, "/send")) {
            c.outcome(d.send("x"));
            c.step();
        } else if (std.mem.eql(u8, req.path, "/wait")) {
            var buf: [64]u8 = undefined;
            const got = d.receive(&buf);
            if (got) |_| {} else |err| c.result.store(@intFromError(err), .release);
            c.outcome(d.send("x"));
            _ = c.said.fetchAdd(1, .release);
        } else if (std.mem.eql(u8, req.path, "/by")) {
            var buf: [64]u8 = undefined;
            // None comes in the time given, and then one does.
            c.outcome(if (d.receiveBy(&buf, 30)) |_| {} else |err| err);
            c.step();
            const got = d.receiveBy(&buf, 60_000) catch null;
            c.most.store(if (got) |bytes| bytes.len + 1 else 0, .release);
            c.step();
        } else if (std.mem.eql(u8, req.path, "/room")) {
            // The queue holds one, and the transport takes none.
            try d.send("1st");
            c.outcome(d.send("2nd"));
            c.step();
            c.outcome(d.sendBy("2nd", 0));
            c.step();
            c.outcome(d.sendBy("2nd", 30));
            c.step();
            c.outcome(d.sendBy("2nd", 60_000));
            c.step();
        } else if (std.mem.eql(u8, req.path, "/listen")) {
            c.step();
            d.listen(.{ .ctx = c, .call = heard });
            c.step();
            d.listen(null);
            c.step();
            var buf: [64]u8 = undefined;
            const got = d.tryReceive(&buf) catch null;
            c.most.store(if (got) |bytes| bytes.len + 1 else 0, .release);
            c.step();
        }
    }

    /// The listener: under the connection's lock, whoever calls it.
    fn heard(ctx: ?*anyopaque, payload: []const u8) void {
        const c: *Chat = @ptrCast(@alignCast(ctx.?));
        const at = c.heard_len.load(.acquire);
        @memcpy(c.heard_log[at..][0..payload.len], payload);
        c.heard_log[at + payload.len] = '|';
        c.heard_len.store(at + payload.len + 1, .release);
    }

    fn heardSoFar(c: *const Chat) []const u8 {
        return c.heard_log[0..c.heard_len.load(.acquire)];
    }
};

fn chatTo(comptime path: []const u8) [5]Field {
    var f = chat_fields;
    f[4].value = path;
    return f;
}

const ChatHow = struct { most: usize = 60, octets: u32 = 1 << 16, queue: u16 = 32, ahead: u8 = 4, ahead_wait_ms: u32 = 500, offered: bool = true, threads: bool = true };

fn chatRig(r: *Rig(StreamsTransport), c: *Chat, how: ChatHow) !void {
    try r.init(.{
        .options = .{ .handler = Chat.handler, .context = c, .connect_protocols = &.{"chat"}, .websocket = true, .datagrams = .{ .octets = how.octets, .queue = how.queue, .ahead = how.ahead, .ahead_wait_ms = how.ahead_wait_ms }, .stream_request = always },
        .client = .{ .datagrams = how.offered },
        .threads = how.threads,
    });
    r.h.t(.server).datagram_max = how.most;
}

test "datagrams sent before the head of the response wait for it" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    _ = try r.request(&chatTo("/early"), false);
    try r.until(&c.said, 1);
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(0, r.h.t(.server).datagrams_sent);
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(1, r.h.t(.server).datagrams_sent);
    try testing.expectEqualStrings("\x00early", r.h.t(.server).datagram_out[0..r.h.t(.server).datagram_out_len]);
}

/// The octets a request holds when its head has been read, of the datagrams `ahead` that were here `pause`
/// before it. Its handler has not taken any.
fn heldAhead(how: ChatHow, ahead: []const []const u8, pause: u64) !usize {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, how);
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    r.h.t(.server).datagrams_in = ahead;
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(0, heldDatagrams(&r));
    try r.wait(pause);
    // A handler that sits in its first step, and then returns.
    _ = try r.request(&chat_fields, false);
    try r.until(&c.said, 1);
    for (0..4) |_| _ = try r.turn();
    return heldDatagrams(&r);
}

test "a datagram that is here before its request waits for the head as the options say: so many, of so many octets, for so long" {
    const ms = std.time.ns_per_ms;
    // Two of the four there may be, and both are the request's when its head is read.
    try testing.expectEqual(3, try heldAhead(.{}, &.{ "\x00a", "\x00bc" }, 0));
    // None are kept, or the newest one.
    try testing.expectEqual(0, try heldAhead(.{ .ahead = 0 }, &.{ "\x00a", "\x00bc" }, 0));
    try testing.expectEqual(2, try heldAhead(.{ .ahead = 1 }, &.{ "\x00a", "\x00bc" }, 0));
    // No longer than a request's queue takes, and never more than the session's 16 KiB.
    try testing.expectEqual(3, try heldAhead(.{ .octets = 3 }, &.{ "\x00abcd", "\x00abc" }, 0));
    // One that is too long for the queue is not kept at all: it does not push out one that fits.
    try testing.expectEqual(3, try heldAhead(.{ .octets = 3, .ahead = 1 }, &.{ "\x00abc", "\x00abcd" }, 0));
    const long: [1 + 16 * 1024 + 1]u8 = @splat(0);
    try testing.expectEqual(16 * 1024, try heldAhead(.{}, &.{long[0 .. long.len - 1]}, 0));
    try testing.expectEqual(0, try heldAhead(.{}, &.{&long}, 0));
    // For as long as the option says, to the nanosecond.
    try testing.expectEqual(3, try heldAhead(.{ .ahead_wait_ms = 100 }, &.{ "\x00a", "\x00bc" }, 100 * ms));
    try testing.expectEqual(0, try heldAhead(.{ .ahead_wait_ms = 100 }, &.{ "\x00a", "\x00bc" }, 100 * ms + 1));
    try testing.expectEqual(3, try heldAhead(.{}, &.{ "\x00a", "\x00bc" }, 500 * ms));
    try testing.expectEqual(0, try heldAhead(.{}, &.{ "\x00a", "\x00bc" }, 500 * ms + 1));
}

test "datagrams the transport has no room for wait, in their order, and the owner is woken for one" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    r.h.t(.server).datagram_room = 0;
    try r.run();
    _ = try r.request(&chatTo("/two"), false);
    try r.until(&c.said, 1);
    for (0..4) |_| _ = try r.turn();
    // The handler sends while nobody drives: the owner has to hear of it.
    r.conn.want.store(false, .release);
    r.conn.attended = false;
    c.go.store(1, .release);
    const w: rigs.Watchdog = .start();
    while (c.said.load(.acquire) < 2) {
        try r.within(&w);
        std.Thread.yield() catch {};
    }
    try testing.expect(r.conn.want.load(.acquire));
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(0, r.h.t(.server).datagrams_sent);
    r.h.t(.server).datagram_room = 1;
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqualStrings("\x00one", r.h.t(.server).datagram_out[0..r.h.t(.server).datagram_out_len]);
    r.h.t(.server).datagram_room = 1;
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqualStrings("\x00two", r.h.t(.server).datagram_out[0..r.h.t(.server).datagram_out_len]);
    try testing.expectEqual(2, r.h.t(.server).datagrams_sent);
}

fn awakeNow() i96 {
    return std.Io.Clock.awake.now(testing.io).nanoseconds;
}

/// Waits for the handler while the owner rests: nobody takes anything out of a queue meanwhile.
fn saidAtRest(r: *Rig(StreamsTransport), c: *Chat, n: u32) !void {
    const w: rigs.Watchdog = .start();
    while (c.said.load(.acquire) < n) {
        try r.within(&w);
        std.Thread.yield() catch {};
    }
}

test "a wait for a datagram with a time ends by itself and the request goes on: the next one is read" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    const id = try r.request(&chatTo("/by"), false);
    try r.until(&c.said, 1);
    const began = awakeNow();
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    try testing.expectEqual(@intFromError(error.Timeout), c.result.load(.acquire));
    try testing.expect(awakeNow() - began >= 30 * std.time.ns_per_ms);
    // The handler waits again, and the datagram that comes wakes it.
    c.go.store(2, .release);
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(2, c.said.load(.acquire));
    r.h.t(.server).datagrams_in = &.{"\x00ping"};
    try r.until(&c.said, 3);
    try testing.expectEqual(5, c.most.load(.acquire));
    try testing.expect(!r.seen(id).ended);
}

test "a send that waits for room: Timeout while the queue stays full, and through as soon as the owner has taken one out" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{ .queue = 1 });
    defer r.deinit();
    defer c.go.store(100, .release);
    r.h.t(.server).datagram_room = 0;
    try r.run();
    _ = try r.request(&chatTo("/room"), false);
    try r.until(&c.said, 1);
    // The head of the response is out, and the owner rests: the queue is what the handler makes of it.
    for (0..4) |_| _ = try r.turn();
    c.go.store(1, .release);
    // `send` does not wait.
    try saidAtRest(&r, &c, 2);
    try testing.expectEqual(@intFromError(error.QueueFull), c.result.load(.acquire));
    try testing.expect(!askedForRoom(&r));
    // With no time to wait it is the same under the other name.
    c.go.store(2, .release);
    try saidAtRest(&r, &c, 3);
    try testing.expectEqual(@intFromError(error.Timeout), c.result.load(.acquire));
    // With 30 ms it takes them.
    const began = awakeNow();
    c.go.store(3, .release);
    try saidAtRest(&r, &c, 4);
    try testing.expectEqual(@intFromError(error.Timeout), c.result.load(.acquire));
    try testing.expect(awakeNow() - began >= 30 * std.time.ns_per_ms);
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(0, r.h.t(.server).datagrams_sent);
    // Whoever waited left word for the owner, to be told of room.
    try testing.expect(askedForRoom(&r));
    // With a minute the handler sleeps. Then there is room for one: the first leaves, and the sender is woken
    // for it, long before its minute is over.
    c.go.store(4, .release);
    const w: rigs.Watchdog = .start();
    while (true) {
        try r.within(&w);
        r.conn.gate.lock();
        const parked = r.conn.gate.parked;
        r.conn.gate.unlock();
        if (parked != 0) break;
        std.Thread.yield() catch {};
    }
    try testing.expectEqual(4, c.said.load(.acquire));
    r.h.t(.server).datagram_room = 1;
    try r.until(&c.said, 5);
    try testing.expectEqual(0, c.result.load(.acquire));
    try testing.expectEqualStrings("\x001st", r.h.t(.server).datagram_out[0..r.h.t(.server).datagram_out_len]);
    r.h.t(.server).datagram_room = 1;
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqualStrings("\x002nd", r.h.t(.server).datagram_out[0..r.h.t(.server).datagram_out_len]);
    try testing.expectEqual(2, r.h.t(.server).datagrams_sent);
    // It was told once, and nobody waits now.
    try testing.expect(!askedForRoom(&r));
}

/// A sender of some request of the connection found its queue full and waits to be told of room.
fn askedForRoom(r: *Rig(StreamsTransport)) bool {
    r.conn.gate.lock();
    defer r.conn.gate.unlock();
    for (r.conn.outs.items) |o| if (o.dg) |d| if (d.full) return true;
    return false;
}

fn heldDatagrams(r: *Rig(StreamsTransport)) usize {
    r.conn.gate.lock();
    defer r.conn.gate.unlock();
    return r.conn.dg_held;
}

test "a handler that listens is told what was queued inside the call and what comes after it by the owner; when it stops, the queue is back" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    _ = try r.request(&chatTo("/listen"), false);
    try r.until(&c.said, 1);
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    // Two come while nobody listens: they are queued, and held.
    const q = r.h.t(.server);
    q.datagrams_in = &.{ "\x00a", "\x00bc" };
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqual(3, heldDatagrams(&r));
    c.go.store(2, .release);
    try r.until(&c.said, 3);
    try testing.expectEqualStrings("a|bc|", c.heardSoFar());
    try testing.expectEqual(0, heldDatagrams(&r));
    // The handler sits in its step, and the owner tells the next one: nothing is kept.
    q.datagrams_in = &.{"\x00d"};
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqualStrings("a|bc|d|", c.heardSoFar());
    try testing.expectEqual(0, heldDatagrams(&r));
    // No listener: what comes waits for `receive` again.
    c.go.store(3, .release);
    try r.until(&c.said, 4);
    q.datagrams_in = &.{"\x00ef"};
    for (0..4) |_| _ = try r.turn();
    try testing.expectEqualStrings("a|bc|d|", c.heardSoFar());
    try testing.expectEqual(2, heldDatagrams(&r));
    c.go.store(4, .release);
    try r.until(&c.said, 5);
    try testing.expectEqual(3, c.most.load(.acquire));
}

test "datagrams sent at the very end of a response go in front of it, with a body and without one" {
    for ([_]bool{ false, true }) |body| {
        var c: Chat = .{};
        var r: Rig(StreamsTransport) = undefined;
        try chatRig(&r, &c, .{ .threads = false });
        defer r.deinit();
        try r.run();
        const id = try r.request(&if (body) chatTo("/last") else chatTo("/bare"), false);
        try r.run();
        try testing.expectEqual(1, r.h.t(.server).datagrams_sent);
        try testing.expect(r.seen(id).ended);
    }
}

test "the size of a datagram is what the transport and the options take, without the id in front" {
    for ([_]struct { most: usize, octets: u32, size: usize }{
        .{ .most = 60, .octets = 1 << 16, .size = 59 },
        .{ .most = 60, .octets = 20, .size = 20 },
    }) |case| {
        var c: Chat = .{};
        var r: Rig(StreamsTransport) = undefined;
        try chatRig(&r, &c, .{ .most = case.most, .octets = case.octets });
        defer r.deinit();
        defer c.go.store(100, .release);
        try r.run();
        _ = try r.request(&chatTo("/sizes"), false);
        try r.until(&c.said, 1);
        c.go.store(1, .release);
        try r.until(&c.said, 2);
        try testing.expectEqual(case.size + 1, c.most.load(.acquire));
        try testing.expectEqual(@intFromError(error.TooLarge), c.result.load(.acquire));
        c.go.store(2, .release);
        try r.until(&c.said, 3);
        try testing.expectEqual(0, c.result.load(.acquire));
        for (0..4) |_| _ = try r.turn();
        try testing.expectEqual(case.size + 1, r.h.t(.server).datagram_out_len);
    }
}

test "a client that takes no datagrams is offered none, and a WebSocket has none" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{ .offered = false });
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    _ = try r.request(&chatTo("/sizes"), false);
    try r.until(&c.said, 1);
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    try testing.expectEqual(0, c.most.load(.acquire));
    try testing.expectEqual(@intFromError(error.Unsupported), c.result.load(.acquire));
    c.go.store(100, .release);
    var ws = chat_fields;
    ws[1].value = "websocket";
    c.websocket_has.store(true, .release);
    const id = try r.request(&ws, false);
    try r.run();
    try testing.expect(!c.websocket_has.load(.acquire));
    try testing.expect(r.seen(id).heads != 0);
}

test "datagrams that were read, or whose request is over, are off what the connection holds" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    _ = try r.request(&chatTo("/read"), false);
    try r.until(&c.said, 1);
    r.h.t(.server).datagrams_in = &.{ "\x00four", "\x00sixsix" };
    for (0..4) |_| _ = try r.turn();
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    try testing.expectEqual(@as(u64, 6), r.conn.queued().unread);
    c.go.store(2, .release);
    try r.run();
    try testing.expectEqual(@as(u64, 0), r.conn.queued().unread);
}

test "a wait for a datagram ends when the client gives the request up, and nothing is sent for it after" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    const id = try r.request(&chatTo("/wait"), false);
    try r.until(&c.said, 1);
    c.go.store(1, .release);
    for (0..4) |_| _ = try r.turn();
    r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
    try r.until(&c.said, 2);
    try testing.expectEqual(@intFromError(error.Closed), c.result.load(.acquire));
}

test "nothing is sent behind the end of a response" {
    var c: Chat = .{};
    var r: Rig(StreamsTransport) = undefined;
    try chatRig(&r, &c, .{});
    defer r.deinit();
    defer c.go.store(100, .release);
    try r.run();
    const id = try r.request(&chatTo("/send"), false);
    try r.until(&c.said, 1);
    r.conn.gate.lock();
    const ended = r.conn.sendEnd(@backingInt(id));
    r.conn.gate.unlock();
    try testing.expectEqual(.ok, ended);
    c.go.store(1, .release);
    try r.until(&c.said, 2);
    try testing.expectEqual(@intFromError(error.Closed), c.result.load(.acquire));
}

test "a datagram for a request that was just given up is not kept" {
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{} } });
    defer r.deinit();
    r.auto = false;
    try r.run();
    const id = try r.request(&chat_fields, false);
    try r.run();
    // Its handler has begun, and the owner has not heard of the end yet.
    r.conn.gate.lock();
    _ = r.conn.abort(@backingInt(id), .internal);
    r.conn.gate.unlock();
    const list = [_][]const u8{"\x00one"};
    r.h.t(.server).datagrams_in = &list;
    _ = r.drive();
    try testing.expectEqual(@as(usize, 0), r.h.t(.server).datagrams_in.len);
    try testing.expectEqual(@as(u64, 0), r.conn.queued().unread);
}

test "over the bound of a connection the oldest datagram goes, whichever request it is of" {
    // Which of the two requests gets what, in the order of arrival.
    for ([_][3]u8{ .{ 1, 0, 0 }, .{ 0, 1, 1 } }) |order| {
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = .{ .handler = idle, .connect_protocols = &.{"chat"}, .datagrams = .{ .connection_octets = 12 } }, .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        try r.run();
        var ids: [2]StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&chat_fields, false);
        try r.run();
        var wire: [3][7]u8 = undefined;
        var list: [3][]const u8 = undefined;
        for (order, &wire, &list, 0..) |to, *w, *l, i| {
            w.* = @splat('a' + @as(u8, @intCast(i)));
            w[0] = to;
            l.* = w;
        }
        r.h.t(.server).datagrams_in = &list;
        for (0..3) |_| _ = try r.turn();
        var octets: [2]usize = @splat(0);
        for (r.conn.outs.items) |o| if (o.dg) |d| {
            octets[@intCast(o.id / 4)] = d.in.octets;
        };
        var want: [2]usize = @splat(0);
        for (order[1..]) |to| want[to] += 6;
        try testing.expectEqualSlices(usize, &want, &octets);
        try testing.expectEqual(@as(u64, 12), r.conn.queued().unread);
        r.auto = true;
        try r.run();
    }
}
