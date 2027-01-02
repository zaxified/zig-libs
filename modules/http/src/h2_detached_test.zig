// SPDX-License-Identifier: MIT

//! Responses left open beside a dispatcher, over HTTP/2 (`h2_server.Options.on_detached`): who is told what and when,
//! that nobody who pushes waits for the client, and that none of it outlives the connection.

const std = @import("std");
const testing = std.testing;
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const sending = @import("h2_send_test.zig");
const tunnels = @import("left_tunnel_test.zig");
const Rig = sending.Rig;
const Pool = tunnels.Pool;
const Detached = h2_server.Detached;

const nap: std.Io.Duration = .fromMilliseconds(1);

/// The embedder: one lock around every call of `Detached`, which `gone` takes.
const Hub = struct {
    lock: std.Io.Mutex = .init,
    subs: [16]Sub = @splat(.{}),
    /// An event that may not come: twice, or in the wrong order, or beside another one.
    wrong: bool = false,
    inside: std.atomic.Value(bool) = .init(false),
    /// Octets pushed from inside the hook, for each `room`.
    on_room: usize = 0,
    /// The hook stays in the next `open` until this is set.
    stall: ?*std.atomic.Value(bool) = null,
    stalls: std.atomic.Value(bool) = .init(false),

    /// By the stream's id, halved, and again after 16.
    const Sub = struct {
        state: enum { none, begun, open, gone } = .none,
        id: u62 = 0,
        /// As its handler named it.
        connection: ?*anyopaque = null,
        d: Detached = undefined,
        rooms: u32 = 0,
        /// Octets of the pattern that were taken, the handler's included.
        sent: usize = 0,
    };

    fn sub(h: *Hub, id: u62) *Sub {
        return &h.subs[@intCast(id / 2 % 16)];
    }

    fn told(ctx: ?*anyopaque, d: Detached, event: h2_server.DetachedEvent) void {
        const h: *Hub = @ptrCast(@alignCast(ctx.?));
        if (h.inside.swap(true, .acq_rel)) h.wrong = true;
        defer h.inside.store(false, .release);
        if (event == .open) if (h.stall) |flag| {
            h.stalls.store(true, .release);
            while (!flag.load(.acquire)) testing.io.sleep(nap, .awake) catch break;
        };
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        switch (event) {
            .open => |id| {
                const s = h.sub(id);
                h.wrong = h.wrong or s.state != .begun or s.id != id or s.connection != d.ptr;
                s.state = .open;
                s.d = d;
            },
            .gone => |id| {
                const s = h.sub(id);
                h.wrong = h.wrong or s.state != .open or s.id != id;
                s.state = .gone;
            },
            .room => |id| {
                const s = h.sub(id);
                h.wrong = h.wrong or s.state != .open or s.id != id;
                s.rooms += 1;
                if (h.on_room != 0) pushTo(s, h.on_room) catch {};
            },
        }
    }

    /// `n` octets, the next of the pattern.
    fn pushTo(s: *Sub, n: usize) !void {
        const data = try testing.allocator.alloc(u8, n);
        defer testing.allocator.free(data);
        for (data, s.sent..) |*o, at| o.* = sending.octet(at);
        try s.d.push(s.id, data);
        s.sent += n;
    }

    fn push(h: *Hub, id: u62, n: usize) !void {
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        const s = h.sub(id);
        if (s.state != .open) return error.StreamGone;
        try pushTo(s, n);
        s.d.flush() catch return error.StreamGone;
    }

    fn close(h: *Hub, id: u62) void {
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        const s = h.sub(id);
        if (s.state == .open) s.d.close(id);
    }

    fn get(h: *Hub, id: u62) Sub {
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        return h.sub(id).*;
    }

    fn until(h: *Hub, id: u62, state: @FieldType(Sub, "state")) !void {
        for (0..sending.patience_ms) |_| {
            for (0..20) |_| {
                if (h.get(id).state == state) return;
                std.Thread.yield() catch {};
            }
            try testing.io.sleep(nap, .awake);
        }
        return error.NeverTold;
    }

    fn untilRooms(h: *Hub, id: u62, n: u32) !void {
        for (0..sending.patience_ms) |_| {
            if (h.get(id).rooms >= n) break;
            try testing.io.sleep(nap, .awake);
        }
        try testing.io.sleep(.fromMilliseconds(5), .awake);
        try testing.expectEqual(n, h.get(id).rooms);
    }

    fn expectRight(h: *Hub) !void {
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        try testing.expect(!h.wrong);
    }
};

/// `/events`: a response left open, which begins with `greets` octets. `/open`: the same before its request is whole. `/late`: one whose handler says so only once
/// `go[0]` is set. `/slow`: answers five octets then, and returns with `go[1]`. `/took`: as many octets as came. And a
/// tunnel, whose handler stays and says everything back.
const App = struct {
    hub: Hub = .{},
    pool: Pool = .{},
    greets: usize = 0,
    go: [2]std.atomic.Value(bool) = @splat(.init(false)),
    slow: std.atomic.Value(u32) = .init(0),
    tunnel: std.atomic.Value(u32) = .init(0),

    fn say(rw: *Server.ResponseWriter, n: usize) !void {
        for (0..n) |at| try rw.writeAll(&.{sending.octet(at)});
    }

    fn wait(flag: *std.atomic.Value(bool)) !void {
        while (!flag.load(.acquire)) try testing.io.sleep(nap, .awake);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const a: *App = @ptrCast(@alignCast(req.context.?));
        if (req.connect_protocol) |p| {
            _ = a.tunnel.fetchAdd(1, .acq_rel);
            defer _ = a.tunnel.fetchSub(1, .acq_rel);
            try rw.upgrade(p);
            const up = req.upgraded(rw).?;
            while (true) {
                try up.writer.writeByte(up.reader.takeByte() catch return);
                try up.writer.flush();
            }
        }
        if (std.mem.eql(u8, req.path, "/took")) return say(rw, try req.reader().discardRemaining());
        if (std.mem.eql(u8, req.path, "/slow")) {
            _ = a.slow.fetchAdd(1, .acq_rel);
            defer _ = a.slow.fetchSub(1, .acq_rel);
            try wait(&a.go[0]);
            try say(rw, 5);
            try rw.flush();
            return wait(&a.go[1]);
        }
        const id: u62 = @intCast(req.stream_id.?);
        {
            a.hub.lock.lockUncancelable(testing.io);
            defer a.hub.lock.unlock(testing.io);
            const s = a.hub.sub(id);
            a.hub.wrong = a.hub.wrong or (s.state != .none and s.state != .gone);
            s.* = .{ .state = .begun, .id = id, .connection = h2_server.connectionOf(req), .sent = a.greets };
        }
        rw.detach();
        try rw.commitHead();
        try say(rw, a.greets);
        if (std.mem.eql(u8, req.path, "/late")) {
            try rw.flush();
            _ = a.slow.fetchAdd(1, .acq_rel);
            defer _ = a.slow.fetchSub(1, .acq_rel);
            try wait(&a.go[0]);
        }
    }

    fn streams(_: ?*anyopaque, preview: h2_server.RequestPreview) bool {
        return std.mem.eql(u8, preview.path(), "/open");
    }

    fn untilCount(n: *std.atomic.Value(u32), want: u32) !void {
        for (0..sending.patience_ms) |_| {
            if (n.load(.acquire) == want) return;
            try testing.io.sleep(nap, .awake);
        }
        return error.NeverSo;
    }

    /// No handler runs but `busy` of them, and nothing is sent or told.
    fn waitQuiet(a: *App, busy: u32) !void {
        return untilCount(&a.pool.busy, busy);
    }
};

const Extra = struct {
    /// The client's, whose connection window stays at 65535 octets then.
    window: ?u31 = null,
    handlers: u32 = 2,
    io: bool = false,
    draining: ?*std.atomic.Value(bool) = null,
    idle: ?*std.atomic.Value(bool) = null,
    waits: ?*h2_server.Waits = null,
    gpa: std.mem.Allocator = testing.allocator,
    limits: h2_server.Limits = .{},
};

fn start(r: *Rig, app: *App, extra: Extra) !void {
    const options: h2_server.Options = .{
        .handler = App.handler,
        .context = app,
        .websocket = true,
        .stream_request = App.streams,
        .dispatcher = .{ .ctx = &app.pool, .spawn = Pool.spawn, .max_concurrent_handlers = extra.handlers, .io = if (extra.io) testing.io else null },
        .draining = extra.draining,
        .idle = extra.idle,
        .waits = extra.waits,
        .limits = extra.limits,
        .on_detached = Hub.told,
        .on_detached_ctx = &app.hub,
    };
    try app.pool.start();
    if (extra.window) |w| try r.startWith(options, .{ .initial_window_size = w }, null) else try r.startOn(extra.gpa, options);
}

fn stop(r: *Rig, app: *App) void {
    for (&app.go) |*flag| flag.store(true, .release);
    r.stop();
    app.pool.stop();
}

fn ask(r: *Rig, path: []const u8) !u31 {
    const id = try r.request("GET", path, true);
    r.seen[id / 2 % 16] = .{};
    try r.send();
    return id;
}

/// A response left open, and the embedder has heard of it.
fn open(r: *Rig, app: *App) !u31 {
    const id = try ask(r, "/events");
    const s = &r.seen[id / 2 % 16];
    while (s.status == 0 and s.reset == null) try r.receive();
    try testing.expectEqual(200, s.status);
    try app.hub.until(id, .open);
    return id;
}

fn receiveOctets(r: *Rig, id: u31, n: usize) !void {
    const s = &r.seen[id / 2 % 16];
    while (s.octets < n and !s.ended and s.reset == null) try r.receive();
    try testing.expectEqual(n, s.octets);
    try testing.expect(s.right);
}

fn expectServes(r: *Rig) !void {
    const id = try r.request("POST", "/took", false);
    r.seen[id / 2 % 16] = .{};
    try r.conn.sendData(&r.wire, id, "12345", true);
    try r.send();
    try testing.expectEqual(5, (try r.receiveUntilEnd(id)).octets);
}

/// Everything the client has sent is taken in.
fn ping(r: *Rig) !void {
    const before = r.acks;
    try r.conn.sendPing(&r.wire, @splat('p'));
    try r.send();
    while (r.acks == before) try r.receive();
}

test "detached: two streams of events, a slow handler and a tunnel on one connection" {
    for ([_]bool{ false, true }) |io| {
        var waits: h2_server.Waits = .{};
        var app: App = .{ .greets = 7 };
        var r: Rig = undefined;
        // Two handlers at a time, and both places are taken below.
        try start(&r, &app, .{ .io = io, .waits = &waits });
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        try app.waitQuiet(0);
        try testing.expect(waits.state.load(.acquire).detached);

        const slow = try ask(&r, "/slow");
        const ws = try r.conn.startStream(&r.wire, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":protocol", .value = "websocket" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = "/ws" },
            .{ .name = ":authority", .value = "t" },
        }, false);
        try r.send();
        try App.untilCount(&app.slow, 1);
        try App.untilCount(&app.tunnel, 1);

        var said: usize = 0;
        for (1..20) |i| {
            try app.hub.push(a, 100);
            try app.hub.push(b, 30);
            try r.conn.sendData(&r.wire, ws, &.{ sending.octet(said), sending.octet(said + 1) }, false);
            said += 2;
            try r.send();
            try receiveOctets(&r, a, 7 + 100 * i);
            try receiveOctets(&r, b, 7 + 30 * i);
            try receiveOctets(&r, ws, said);
        }
        try testing.expectEqual(0, r.seen[slow / 2].status);
        try testing.expectEqual(2, app.hub.get(a).d.count());

        app.hub.close(a);
        const s = try r.receiveUntilEnd(a);
        try testing.expect(s.ended and s.reset == null);
        try app.hub.until(a, .gone);
        try testing.expectError(error.StreamGone, app.hub.get(b).d.push(a, "x"));
        // The other goes on, and the handlers have not moved.
        try app.hub.push(b, 1);
        try receiveOctets(&r, b, 7 + 30 * 19 + 1);
        try testing.expectEqual(1, app.slow.load(.acquire));
        for (&app.go) |*flag| flag.store(true, .release);
        try testing.expectEqual(5, (try r.receiveUntilEnd(slow)).octets);
        try app.hub.expectRight();
    }
}

test "detached: the client resets one while the embedder pushes to it, and the other goes on" {
    for (0..10) |_| {
        var app: App = .{};
        var r: Rig = undefined;
        // A client leaves a stream of events by resetting it: no reset is allowed here, and none is counted.
        try start(&r, &app, .{ .limits = .{ .max_reset_streams = 0 } });
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        const Sender = struct {
            fn run(h: *Hub, id: u62, done: *std.atomic.Value(bool)) void {
                while (!done.load(.acquire)) h.push(id, 100) catch |err| switch (err) {
                    error.WouldBlock => std.Thread.yield() catch {},
                    else => return,
                };
            }
        };
        var done: std.atomic.Value(bool) = .init(false);
        var threads: [2]std.Thread = undefined;
        for (&threads, [_]u62{ a, b }) |*t, id| t.* = try std.Thread.spawn(.{}, Sender.run, .{ &app.hub, id, &done });
        defer for (threads) |t| t.join();
        defer done.store(true, .release);
        try receiveSome(&r, a, 1000);
        try r.conn.sendRstStream(&r.wire, a, .cancel);
        try r.send();
        const before = r.seen[b / 2].octets;
        try receiveSome(&r, b, before + 20_000);
        try testing.expect(r.seen[b / 2].right);
        // (Read on: who pushes may be waiting for room that only this makes.)
        while (app.hub.get(a).state != .gone) try r.receive();
        try testing.expectEqual(.open, app.hub.get(b).state);
        try app.hub.expectRight();
    }
}

fn receiveSome(r: *Rig, id: u31, n: usize) !void {
    while (r.seen[id / 2].octets < n) try r.receive();
}

test "detached: a stream without window is refused and told of room once there is enough, and another goes on" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{ .window = 10 });
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    try r.conn.sendWindowUpdate(&r.wire, b, 1 << 20);
    try ping(&r);
    try testing.expectEqual(10, app.hub.get(a).d.writable(a));
    try testing.expectError(error.WouldBlock, app.hub.push(a, 11));
    try app.hub.push(a, 10); // less than what was refused: that still waits for its room
    try testing.expectEqual(0, app.hub.get(a).d.writable(a));
    for (1..50) |i| {
        try app.hub.push(b, 300);
        try receiveOctets(&r, b, 300 * i);
    }
    try receiveOctets(&r, a, 10);
    try r.conn.sendWindowUpdate(&r.wire, a, 10);
    try ping(&r);
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    try app.hub.untilRooms(a, 1);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 12));
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    try app.hub.untilRooms(a, 2);
    try app.hub.push(a, 12);
    try receiveOctets(&r, a, 22);
    try testing.expectEqual(0, app.hub.get(b).rooms);
    // Nothing is said twice.
    try ping(&r);
    try app.hub.untilRooms(a, 2);
    try app.hub.expectRight();
}

test "detached: an embedder that is slow in the hook holds up neither requests nor pushes, and is told one thing at a time" {
    var go: std.atomic.Value(bool) = .init(false);
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{ .window = 10 });
    defer stop(&r, &app);
    defer go.store(true, .release);
    const a = try open(&r, &app);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 11));
    app.hub.stall = &go;
    const b = try ask(&r, "/events");
    while (!app.hub.stalls.load(.acquire)) try r.io.sleep(nap, .awake);
    try expectServes(&r);
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    // There is room, and nobody could say so yet. A push of as much takes the event away.
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try app.hub.push(a, 11);
    try receiveOctets(&r, a, 11);
    go.store(true, .release);
    try app.hub.until(b, .open);
    try app.hub.untilRooms(a, 0);
    try app.hub.expectRight();
}

test "detached: room that several wait for is offered in turn" {
    var app: App = .{};
    app.hub.on_room = 100;
    var r: Rig = undefined;
    try start(&r, &app, .{ .window = 1 << 20 });
    defer stop(&r, &app);
    var ids: [3]u31 = undefined;
    for (&ids) |*id| id.* = try open(&r, &app);
    // The window of the connection is used up, and each has more than it may say.
    try app.hub.push(ids[0], 65_535);
    try receiveOctets(&r, ids[0], 65_535);
    for (ids) |id| try testing.expectError(error.WouldBlock, app.hub.push(id, 100));
    for (1..4) |round| {
        for (ids) |_| {
            try r.conn.sendWindowUpdate(&r.wire, 0, 100);
            try ping(&r);
            try app.waitQuiet(0);
        }
        for (ids) |id| {
            try testing.expectEqual(round, app.hub.get(id).rooms);
            try testing.expectError(error.WouldBlock, app.hub.push(id, 100));
        }
    }
    try app.hub.expectRight();
}

test "detached: what waits for a client that reads nothing is bounded, and who was refused is told when it is out" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    try app.waitQuiet(0);
    // With nothing under way one push is taken whole, longer than the bound too.
    try app.hub.push(a, 200_000);
    try r.to_client.waitFull();
    var sent: usize = 200_000;
    while (sent < 1 << 20) : (sent += 5000) app.hub.push(a, 5000) catch |err| {
        try testing.expectEqual(error.WouldBlock, err);
        break;
    };
    // Behind it 128 KiB at the most: 26 frames of 5009 octets.
    try testing.expectEqual(200_000 + 26 * 5000, sent);
    try testing.expectError(error.WouldBlock, app.hub.push(b, 5000));
    try testing.expectEqual(0, app.hub.get(b).rooms);
    try receiveOctets(&r, a, sent);
    try app.hub.untilRooms(a, 1);
    try app.hub.untilRooms(b, 1);
    try app.hub.push(b, 5000);
    try receiveOctets(&r, b, 5000);
}

test "detached: a connection that stops waits for what is open, and ends when the embedder has closed it" {
    for ([_]bool{ false, true }) |io| {
        var draining: std.atomic.Value(bool) = .init(false);
        var idle: std.atomic.Value(bool) = .init(false);
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{ .draining = &draining, .idle = &idle, .io = io });
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        draining.store(true, .release);
        try ping(&r);
        try testing.expectEqual(1, r.goaways);
        for ([_]u31{ a, b }) |id| {
            try app.hub.push(id, 100);
            try receiveOctets(&r, id, 100);
            try testing.expect(!idle.load(.acquire));
            app.hub.close(id);
            try testing.expect((try r.receiveUntilEnd(id)).ended);
            try app.hub.until(id, .gone);
        }
        try testing.expect(idle.load(.acquire));
        // What `idle` asks the caller for. Nothing more comes, and no second GOAWAY.
        r.to_server.end(.closed);
        while (true) r.receive() catch break;
        try testing.expect(r.to_client.closed);
        try testing.expectEqual(1, r.goaways);
        try app.hub.expectRight();
    }
}

test "detached: the peer's GOAWAY leaves what is open alone, and the last one closed ends the connection" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    try r.conn.sendGoaway(&r.wire, .no_error, "");
    try ping(&r);
    try app.hub.push(a, 100);
    try receiveOctets(&r, a, 100);
    app.hub.close(a);
    try testing.expect((try r.receiveUntilEnd(a)).ended);
    try app.hub.until(a, .gone);
    try r.conn.sendPing(&r.wire, @splat('p'));
    try r.send();
    while (true) r.receive() catch break;
    try testing.expect(r.to_client.closed);
}

test "detached: the connection is cut while others push: each is told once, and no push is inside any more" {
    for (0..20) |round| {
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{ .io = round % 2 == 0 });
        defer stop(&r, &app);
        var ids: [4]u31 = undefined;
        for (&ids) |*id| id.* = try open(&r, &app);
        const Sender = struct {
            fn run(h: *Hub, id: u62) void {
                while (true) h.push(id, 300) catch |err| switch (err) {
                    error.WouldBlock => std.Thread.yield() catch {},
                    else => return,
                };
            }
        };
        var threads: [4]std.Thread = undefined;
        for (&threads, ids) |*t, id| t.* = try std.Thread.spawn(.{}, Sender.run, .{ &app.hub, id });
        try r.to_client.waitFull();
        r.to_server.end(.closed);
        r.to_client.end(.cut);
        for (threads) |t| t.join();
        for (ids) |id| try app.hub.until(id, .gone);
        try app.hub.expectRight();
    }
}

test "detached: the end of the connection is told at once, not after the last handler, whose own response then ends" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const late = try ask(&r, "/late");
    try App.untilCount(&app.slow, 1);
    while (r.seen[late / 2].status == 0) try r.receive();
    r.to_server.end(.closed);
    try app.hub.until(a, .gone);
    try testing.expectEqual(1, app.slow.load(.acquire));
    app.go[0].store(true, .release);
    while (true) r.receive() catch break;
    try testing.expect(r.to_client.closed);
    // It came too late: nobody would have told that it is over.
    try testing.expectEqual(.begun, app.hub.get(late).state);
    try testing.expect(r.seen[late / 2].ended);
    try app.hub.expectRight();
}

test "detached: once a write to the client failed all are over, though the client may still be read" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    r.to_client.end(.cut);
    while (true) app.hub.push(a, 10) catch |err| switch (err) {
        error.WouldBlock => std.Thread.yield() catch {},
        else => break,
    };
    try app.hub.until(a, .gone);
    try app.hub.until(b, .gone);
    try testing.expect(!r.to_client.closed);
    try app.hub.expectRight();
}

test "detached: a dispatcher that is full has nobody to send: nothing is taken, and an end leaves with the next octets" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    const c = try open(&r, &app);
    const slow = try ask(&r, "/slow");
    try App.untilCount(&app.slow, 1);
    try app.waitQuiet(1);
    app.pool.full.store(true, .release);
    try testing.expectError(error.Overloaded, app.hub.push(a, 100));
    app.hub.close(a);
    try testing.io.sleep(.fromMilliseconds(5), .awake);
    try testing.expectEqual(.open, app.hub.get(a).state);
    try ping(&r);
    try testing.expect((try r.receiveUntilEnd(a)).ended);
    try testing.expectEqual(0, r.seen[a / 2].octets);
    try app.hub.until(a, .gone);
    // And with what a handler writes, if the client says nothing. (The handler stays.)
    app.hub.close(b);
    try testing.io.sleep(.fromMilliseconds(5), .awake);
    app.pool.full.store(false, .release);
    app.go[0].store(true, .release);
    try testing.expect((try r.receiveUntilEnd(b)).ended);
    try app.hub.until(b, .gone);
    try testing.expectEqual(1, app.slow.load(.acquire));
    try receiveOctets(&r, slow, 5);
    try app.hub.push(c, 100);
    try receiveOctets(&r, c, 100);
    try app.hub.expectRight();
}

test "detached: what is open counts among the client's streams" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{ .limits = .{ .max_concurrent_streams = 2 } });
    defer stop(&r, &app);
    const a = try open(&r, &app);
    _ = try open(&r, &app);
    try app.waitQuiet(0);
    // (The client's own count is the server's: this one has to overlook it.)
    r.conn.remote_settings.max_concurrent_streams = null;
    try testing.expectEqual(.refused_stream, (try r.receiveUntilEnd(try ask(&r, "/events"))).reset);
    app.hub.close(a);
    try testing.expect((try r.receiveUntilEnd(a)).ended);
    try app.hub.until(a, .gone);
    try app.waitQuiet(0);
    try expectServes(&r);
}

test "detached: a request that goes on behind its response is dropped, and the client told to stop at the end" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try r.request("POST", "/open", false);
    try r.send();
    try app.hub.until(a, .open);
    var data: [8000]u8 = @splat('x');
    // Three windows of it: each octet is given back.
    for (0..25) |_| {
        while (@min(r.conn.stream(a).?.send_window, r.conn.conn_send_window) < data.len) try r.receive();
        try r.conn.sendData(&r.wire, a, &data, false);
        try r.send();
    }
    try app.hub.push(a, 100);
    try receiveOctets(&r, a, 100);
    app.hub.close(a);
    try testing.expect((try r.receiveUntilEnd(a)).ended);
    while (r.seen[a / 2].reset == null) try r.receive();
    try testing.expectEqual(.no_error, r.seen[a / 2].reset);
    try app.hub.until(a, .gone);
    try expectServes(&r);
    try app.hub.expectRight();
}

test "detached: a thousand that come and go leave nothing behind" {
    var watched: tunnels.Watched = .{ .needle = "nothing of this name" };
    var app: App = .{ .greets = 3 };
    var r: Rig = undefined;
    try start(&r, &app, .{ .gpa = watched.allocator() });
    defer stop(&r, &app);
    const stays = try open(&r, &app);
    var early: usize = 0;
    for (0..1000) |i| {
        // (Its place among the 16 would be taken over.)
        const skip = (r.conn.next_local_stream_id / 2) % 16 == stays / 2;
        if (skip) {
            try expectServes(&r);
            continue;
        }
        const id = try open(&r, &app);
        try app.hub.push(id, 20);
        try receiveOctets(&r, id, 23);
        if (i % 2 == 0) {
            app.hub.close(id);
            try testing.expect((try r.receiveUntilEnd(id)).ended);
        } else {
            try r.conn.sendRstStream(&r.wire, id, .cancel);
            try r.send();
        }
        try app.hub.until(id, .gone);
        if (i != 100) continue;
        try app.waitQuiet(0);
        early = watched.out.load(.acquire);
    }
    try app.waitQuiet(0);
    try testing.expectEqual(early, watched.out.load(.acquire));
    try testing.expectEqual(1, app.hub.get(stays).d.count());
    try app.hub.expectRight();
}
