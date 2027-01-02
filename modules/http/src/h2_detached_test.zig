// SPDX-License-Identifier: MIT

//! Responses left open beside a dispatcher, over HTTP/2 (`h2_server.Options.on_detached`): who is told what and when,
//! that nobody who pushes waits for the client, and that none of it outlives the connection.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const testkit = @import("testkit");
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
    /// Octets pushed from inside the hook, for each `room`, and once more for which there is none.
    on_room: usize = 0,
    /// The hook stays in the next `stall_on` until this is set.
    stall: ?*std.atomic.Value(bool) = null,
    stall_on: std.meta.Tag(h2_server.DetachedEvent) = .open,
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
        if (event == h.stall_on) if (h.stall) |flag| {
            h.stalls.store(true, .release);
            while (!flag.load(.acquire)) testing.io.sleep(nap, .awake) catch break;
        };
        h.lock.lockUncancelable(testing.io);
        defer h.lock.unlock(testing.io);
        _ = d.count(); // takes the lock of the connection, on whatever task this is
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
                if (h.on_room != 0) for (0..2) |_| pushTo(s, h.on_room) catch {};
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
/// tunnel, whose handler stays and says everything back; at `/left` it leaves, and at `/left-late` once `go[0]` is set.
const App = struct {
    hub: Hub = .{},
    pool: Pool = .{},
    greets: usize = 0,
    go: [2]std.atomic.Value(bool) = @splat(.init(false)),
    slow: std.atomic.Value(u32) = .init(0),
    tunnel: std.atomic.Value(u32) = .init(0),
    left: Left = .{},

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
            if (std.mem.startsWith(u8, req.path, "/left")) {
                if (std.mem.eql(u8, req.path, "/left-late")) try wait(&a.go[0]);
                return up.leave(&a.left.tunnel);
            }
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

    fn soon(flag: *std.atomic.Value(bool)) !void {
        for (0..sending.patience_ms) |_| {
            if (flag.load(.acquire)) return;
            try testing.io.sleep(nap, .awake);
        }
        return error.NeverSo;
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

/// A tunnel without a handler that publishes to responses left open from inside `on_data`, where the lock of the
/// connection is held.
const Left = struct {
    tunnel: Server.LeftTunnel = .{ .on_data = onData, .on_end = onEnd },
    d: Detached = undefined,
    /// Each octet of the client pushes ten here, a zero closes `closes`, and 0xff stays inside until `leave`.
    to: u62 = 0,
    inside: std.atomic.Value(bool) = .init(false),
    leave: std.atomic.Value(bool) = .init(false),
    closes: u62 = 0,
    sent: usize = 0,
    calls: std.atomic.Value(u32) = .init(0),
    wrong: bool = false,
    over: std.atomic.Value(bool) = .init(false),

    fn onData(t: *Server.LeftTunnel, bytes: []const u8) Server.LeftTunnel.Next {
        const l: *Left = @alignCast(@fieldParentPtr("tunnel", t));
        for (bytes) |b| {
            if (b == 0xff) {
                // (No tunnel may do that.)
                l.inside.store(true, .release);
                while (!l.leave.load(.acquire)) testing.io.sleep(nap, .awake) catch break;
                continue;
            }
            if (b == 0) {
                const before = l.d.count();
                l.d.close(l.closes);
                l.wrong = l.wrong or l.d.count() != before - 1 or l.d.writable(l.closes) != 0;
                if (l.d.push(l.closes, "x")) |_| {
                    l.wrong = true;
                } else |err| l.wrong = l.wrong or err != error.StreamGone;
                continue;
            }
            var ten: [10]u8 = undefined;
            for (&ten, l.sent..) |*o, at| o.* = sending.octet(at);
            l.wrong = l.wrong or l.d.writable(l.to) < ten.len;
            l.d.push(l.to, &ten) catch {
                l.wrong = true;
                continue;
            };
            l.sent += ten.len;
        }
        l.d.flush() catch {
            l.wrong = true;
        };
        _ = l.calls.fetchAdd(1, .acq_rel);
        return .proceed;
    }

    fn onEnd(t: *Server.LeftTunnel, _: Server.LeftTunnel.End) void {
        const l: *Left = @alignCast(@fieldParentPtr("tunnel", t));
        l.over.store(true, .release);
    }
};

/// The server's memory, which fails for as many blocks as `fail` says.
const Failing = struct {
    fail: std.atomic.Value(u32) = .init(0),

    fn allocator(f: *Failing) std.mem.Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *Failing = @ptrCast(@alignCast(ctx));
        const left = f.fail.load(.acquire);
        if (left != 0) {
            f.fail.store(left - 1, .release);
            return null;
        }
        return testing.allocator.rawAlloc(len, alignment, ra);
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(memory, alignment, ra);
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
    end_read: bool = true,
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
        .end_read = if (extra.end_read) endRead else null,
        .end_read_ctx = r,
    };
    try app.pool.start();
    if (extra.window) |w| try r.startWith(options, .{ .initial_window_size = w }, null) else try r.startOn(extra.gpa, options);
}

fn endRead(ctx: ?*anyopaque) void {
    const r: *Rig = @ptrCast(@alignCast(ctx.?));
    r.to_server.end(.closed);
}

/// What came before the end, which comes without another word of the client, and not because the server gave up
/// waiting for one.
fn receiveRest(r: *Rig) !void {
    while (true) r.receive() catch break;
    try testing.expect(r.to_client.closed);
    try testing.expect(!r.to_server.timed_out);
}

fn askTunnel(r: *Rig, path: []const u8) !u31 {
    const id = try r.conn.startStream(&r.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
    }, false);
    r.seen[id / 2 % 16] = .{};
    try r.send();
    return id;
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
        const ws = try askTunnel(&r, "/ws");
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
        const most = r.seen[b / 2].octets + 50_000_000;
        while (app.hub.get(a).state != .gone) {
            if (r.seen[b / 2].octets > most) return error.NeverTold;
            try r.receive();
        }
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
    try app.hub.push(a, 10);
    try testing.expectEqual(0, app.hub.get(a).d.writable(a));
    try testing.expectError(error.WouldBlock, app.hub.push(a, 5));
    for (1..50) |i| {
        try app.hub.push(b, 300);
        try receiveOctets(&r, b, 300 * i);
    }
    try receiveOctets(&r, a, 10);
    try r.conn.sendWindowUpdate(&r.wire, a, 4);
    try ping(&r);
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try app.hub.push(a, 3); // less than what was refused: that still waits for its room
    try r.conn.sendWindowUpdate(&r.wire, a, 3);
    try ping(&r);
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    try app.hub.untilRooms(a, 1);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 6));
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    try app.hub.untilRooms(a, 2);
    try app.hub.push(a, 6);
    try receiveOctets(&r, a, 19);
    try testing.expectEqual(0, app.hub.get(b).rooms);
    // Nothing is said twice.
    try ping(&r);
    try app.hub.untilRooms(a, 2);
    try app.hub.expectRight();
}

test "detached: a push no longer than the window HTTP/2 begins with waits for room, and a longer one only if the client ever gave so much" {
    var app: App = .{};
    var r: Rig = undefined;
    // No credit for any stream at first.
    try start(&r, &app, .{ .window = 0 });
    defer stop(&r, &app);
    const a = try open(&r, &app);
    try testing.expectError(error.WouldBlock, app.hub.push(a, h2.default_initial_window_size));
    try testing.expectError(error.WouldBlock, app.hub.push(a, 11));
    // A client that leaves its windows alone would never have room for it. The one before still waits.
    try testing.expectError(error.Overloaded, app.hub.push(a, h2.default_initial_window_size + 1));
    try r.conn.sendWindowUpdate(&r.wire, a, 10);
    try ping(&r);
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try r.conn.sendWindowUpdate(&r.wire, a, 1);
    try ping(&r);
    try app.hub.untilRooms(a, 1);
    try app.hub.push(a, 11);
    try receiveOctets(&r, a, 11);
    // One that gives its streams more by its settings.
    try testing.expectError(error.WouldBlock, app.hub.push(a, 3000));
    try h2.encodeSettings(testing.allocator, &r.wire, .{ .initial_window_size = 3000 });
    r.conn.streams.getPtr(a).?.recv_window += 3000; // (`conn` was not told)
    try ping(&r);
    try app.hub.untilRooms(a, 2);
    try app.hub.push(a, 3000);
    try receiveOctets(&r, a, 3011);
    // The stream has room, the connection (3011 of its 65,535 are used) does not.
    const b = try open(&r, &app);
    try r.conn.sendWindowUpdate(&r.wire, b, 1 << 20);
    try ping(&r);
    try testing.expectError(error.Overloaded, app.hub.push(b, 150_000));
    try testing.expectError(error.WouldBlock, app.hub.push(b, 65_000));
    try r.conn.sendWindowUpdate(&r.wire, 0, 100_000);
    try ping(&r);
    try app.hub.untilRooms(b, 1);
    try app.hub.push(b, 150_000);
    try receiveOctets(&r, b, 150_000);
    // What was given once may be given again. A stream that had less has to be given it first.
    try testing.expectError(error.WouldBlock, app.hub.push(b, 150_000));
    try testing.expectError(error.Overloaded, app.hub.push(a, 150_000));
    try app.hub.expectRight();
}

test "detached: a push as long as what the client gives every stream at first waits for room, though the handler has used some of it" {
    var app: App = .{ .greets = 50_000 };
    var r: Rig = undefined;
    try start(&r, &app, .{ .window = 100_000 });
    defer stop(&r, &app);
    try r.conn.sendWindowUpdate(&r.wire, 0, 100_000);
    try ping(&r);
    const a = try ask(&r, "/events");
    try receiveOctets(&r, a, 50_000);
    try app.hub.until(a, .open);
    try testing.expectError(error.Overloaded, app.hub.push(a, 100_001));
    try testing.expectError(error.WouldBlock, app.hub.push(a, 100_000));
    try r.conn.sendWindowUpdate(&r.wire, a, 50_000);
    try ping(&r);
    try app.hub.untilRooms(a, 1);
    try app.hub.push(a, 100_000);
    try receiveOctets(&r, a, 150_000);
    // What it gave once is remembered also where no push was refused meanwhile.
    try r.conn.sendWindowUpdate(&r.wire, a, 140_000);
    try r.conn.sendWindowUpdate(&r.wire, 0, 150_000);
    try ping(&r);
    try app.hub.push(a, 60_000);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 140_000));
    try testing.expectError(error.Overloaded, app.hub.push(a, 140_001));
    try receiveOctets(&r, a, 210_000);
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
    const c = try open(&r, &app);
    try app.hub.push(a, 10);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 5));
    app.hub.stall = &go;
    const b = try ask(&r, "/events");
    try App.soon(&app.hub.stalls);
    try expectServes(&r);
    try r.conn.sendWindowUpdate(&r.wire, a, 10);
    try ping(&r);
    // There is room, and nobody could say so yet. A push of as much takes the event away, and there is room left.
    try testing.expectEqual(0, app.hub.get(a).rooms);
    try app.hub.push(a, 5);
    try receiveOctets(&r, a, 15);
    // One that is closed is over at once, before it is told, and a second time changes nothing.
    const d = app.hub.get(c).d;
    for (0..2) |_| d.close(c);
    try testing.expectError(error.StreamGone, d.push(c, "x"));
    try testing.expectEqual(0, d.writable(c));
    try testing.expectEqual(2, d.count());
    try testing.expectEqual(.open, app.hub.get(c).state);
    go.store(true, .release);
    try app.hub.until(b, .open);
    try app.hub.until(c, .gone);
    try app.hub.untilRooms(a, 0);
    try testing.expectEqual(2, d.count());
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
    // The window of the connection is used up, and each has more than it may say, also after its turn.
    try app.hub.push(ids[0], 65_535);
    try receiveOctets(&r, ids[0], 65_535);
    for (ids) |id| try testing.expectError(error.WouldBlock, app.hub.push(id, 100));
    var told: u32 = 0;
    for (1..4) |round| {
        for (ids) |_| {
            try r.conn.sendWindowUpdate(&r.wire, 0, 100);
            try r.send();
            // (The connection's own task tells it, after the answer to a PING has gone.)
            told += 1;
            for (0..sending.patience_ms) |_| {
                var sum: u32 = 0;
                for (ids) |id| sum += app.hub.get(id).rooms;
                if (sum >= told) break;
                try testing.io.sleep(nap, .awake);
            } else return error.NeverTold;
            try app.waitQuiet(0);
        }
        for (ids) |id| try testing.expectEqual(round, app.hub.get(id).rooms);
    }
    try app.hub.expectRight();
}

test "detached: one that is pushed to without a pause keeps neither room nor news from the others" {
    for (0..3) |_| {
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        const c = try open(&r, &app);
        const Sender = struct {
            fn run(h: *Hub, d: Detached, id: u62, done: *std.atomic.Value(bool)) void {
                // (Past the lock of the hub, or the hook would wait for its turn there. It is over before the
                // connection is, as the lock would see to. The octets are of no pattern.)
                _ = h;
                const some: [3000]u8 = @splat('x');
                while (!done.load(.acquire)) d.push(id, &some) catch |err| switch (err) {
                    error.WouldBlock => std.Thread.yield() catch {},
                    else => return,
                };
            }
        };
        var done: std.atomic.Value(bool) = .init(false);
        var threads: [3]std.Thread = undefined;
        const d = app.hub.get(a).d;
        for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Sender.run, .{ &app.hub, d, a, &done });
        defer for (threads) |t| t.join();
        defer done.store(true, .release);
        try receiveSome(&r, a, 300_000);
        // Each is told within a few batches: what they are measured by is what goes to `a` meanwhile.
        app.hub.close(c);
        var before = r.seen[a / 2].octets;
        while (app.hub.get(c).state != .gone) {
            if (r.seen[a / 2].octets > before + 5_000_000) return error.NeverTold;
            try r.receive();
        }
        // More than may wait beside anything else: it has room only with nothing staged.
        while (true) app.hub.push(b, 150_000) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            break;
        };
        before = r.seen[a / 2].octets;
        while (app.hub.get(b).rooms == 0) {
            if (r.seen[a / 2].octets > before + 5_000_000) return error.NeverTold;
            try r.receive();
        }
        try app.hub.expectRight();
    }
}

test "detached: room is kept for the one that waits, while a batch is on its way and until the hook has returned" {
    var go: std.atomic.Value(bool) = .init(false);
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    defer go.store(true, .release);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    try app.waitQuiet(0);
    try app.hub.push(a, 200_000);
    try r.to_client.waitFull();
    try app.hub.push(a, 100_000);
    try testing.expectError(error.WouldBlock, app.hub.push(b, 150_000));
    try receiveSome(&r, a, 200_001);
    // The second batch is on its way, and nothing is staged: a push now would be there when the sender looks again.
    try testing.expectError(error.WouldBlock, app.hub.push(a, 3000));
    try testing.expectEqual(0, app.hub.get(b).rooms);
    app.hub.stall_on = .room;
    app.hub.stall = &go;
    try receiveOctets(&r, a, 300_000);
    try App.soon(&app.hub.stalls);
    try testing.expectError(error.WouldBlock, app.hub.push(a, 100));
    try app.hub.push(b, 150_000);
    go.store(true, .release);
    try receiveOctets(&r, b, 150_000);
    try app.hub.untilRooms(b, 1);
    try app.hub.untilRooms(a, 1);
    try app.hub.push(a, 100);
    try receiveOctets(&r, a, 300_100);
    try app.hub.expectRight();
}

test "detached: while one waits for less to be staged the others wait with it, and not for one that is over" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    const others = [_]u31{ try open(&r, &app), try open(&r, &app) };
    try app.waitQuiet(0);
    try app.hub.push(a, 200_000);
    try r.to_client.waitFull();
    // The client reads nothing, so what is staged now stays.
    try app.hub.push(a, 100);
    try testing.expectError(error.WouldBlock, app.hub.push(b, 150_000));
    try app.hub.push(b, 10); // it keeps nothing from itself
    try testing.expectError(error.WouldBlock, app.hub.push(a, 100));
    try testing.expectEqual(0, app.hub.get(a).d.writable(a));
    // Others are told what they have to hear meanwhile, and `a` is not told of room that it would not get.
    for (others) |id| {
        app.hub.close(id);
        try r.conn.sendPing(&r.wire, @splat('p'));
        try r.send();
        try app.hub.until(id, .gone);
    }
    try testing.expectEqual(0, app.hub.get(a).rooms);
    app.hub.close(b);
    try app.hub.push(a, 100);
    try receiveOctets(&r, a, 200_200);
    try testing.expectEqual(10, (try r.receiveUntilEnd(b)).octets);
    try app.hub.until(b, .gone);
    try app.hub.expectRight();
}

test "detached: a tunnel pushes to the responses beside it from inside on_data, before and after its handler left" {
    for ([_]bool{ false, true }) |io| for ([_][]const u8{ "/left", "/left-late" }) |path| {
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{ .io = io });
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        app.left.d = app.hub.get(a).d;
        app.left.to = a;
        app.left.closes = b;
        const t = try askTunnel(&r, path);
        try r.conn.sendData(&r.wire, t, "12345", false);
        try ping(&r);
        // The task that sends is asked for in there, and a dispatcher may run others before it has it.
        try app.waitQuiet(@intFromBool(std.mem.eql(u8, path, "/left-late")));
        app.pool.gate.store(h2_server.gateOf(app.left.d), .release);
        app.go[0].store(true, .release);
        try receiveOctets(&r, a, 50);
        for (0..20) |i| {
            try r.conn.sendData(&r.wire, t, "123", false);
            try r.send();
            try receiveOctets(&r, a, 80 + 30 * i);
        }
        try r.conn.sendData(&r.wire, t, &.{0}, false);
        try r.send();
        try testing.expect((try r.receiveUntilEnd(b)).ended);
        try app.hub.until(b, .gone);
        try ping(&r);
        try testing.expect(!app.left.wrong);
        try testing.expect(app.pool.asked.load(.acquire) != 0);
        try testing.expect(!app.pool.mistaken.load(.acquire));
        // From outside it is as ever: who is not in `on_data` takes the lock.
        try app.hub.get(a).d.push(a, &.{sending.octet(650)});
        try receiveOctets(&r, a, 651);
        // So does the task that was in there: this is told by the connection's own, and the hook calls.
        try ping(&r);
        try r.conn.sendRstStream(&r.wire, a, .cancel);
        try ping(&r);
        try app.hub.until(a, .gone);
        try app.hub.expectRight();
    };
}

test "detached: what is pushed from on_data does not keep the connection from reading a client that reads nothing" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    app.left.d = app.hub.get(a).d;
    app.left.to = a;
    app.left.leave.store(true, .release);
    const t = try askTunnel(&r, "/left");
    try ping(&r);
    try app.waitQuiet(0);
    try app.hub.push(a, 200_000);
    try r.to_client.waitFull();
    // 76 000 octets of frames, more than the connection's own may be while another task sends (64 KiB).
    const many: [4000]u8 = @splat('x');
    try r.conn.sendData(&r.wire, t, &many, false);
    try r.send();
    try App.untilCount(&app.left.calls, 1); // so that the next one is a batch of its own
    try r.conn.sendData(&r.wire, t, "\xff", false);
    try r.send();
    try App.soon(&app.left.inside);
    try receiveSome(&r, a, 240_000);
    try testing.expect(!app.left.wrong);
}

test "detached: a call from elsewhere waits while a tunnel is in on_data" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const d = app.hub.get(a).d;
    app.left.d = d;
    const t = try askTunnel(&r, "/left");
    try ping(&r);
    const Counter = struct {
        fn run(of: Detached, calls: *std.atomic.Value(bool), done: *std.atomic.Value(bool)) void {
            calls.store(true, .release);
            _ = of.count();
            done.store(true, .release);
        }
    };
    var done: std.atomic.Value(bool) = .init(false);
    defer app.left.leave.store(true, .release);
    try r.conn.sendData(&r.wire, t, "\xff", false);
    try r.send();
    try App.soon(&app.left.inside);
    var calls: std.atomic.Value(bool) = .init(false);
    var thread = try std.Thread.spawn(.{}, Counter.run, .{ d, &calls, &done });
    App.soon(&calls) catch {};
    try r.io.sleep(.fromMilliseconds(20), .awake);
    const early = done.load(.acquire);
    app.left.leave.store(true, .release);
    thread.join();
    try testing.expect(!early);
}

test "detached: an end there is no memory for is a reset, and without memory for that the connection ends" {
    for ([_]u32{ 1, 1000, 1000 }, [_]bool{ true, true, false }) |fail, end_read| {
        var failing: Failing = .{};
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{ .gpa = failing.allocator(), .end_read = end_read });
        defer stop(&r, &app);
        const a = try open(&r, &app);
        const b = try open(&r, &app);
        try app.waitQuiet(0);
        // A send is under way, so what is staged now needs a block of its own.
        try app.hub.push(a, 200_000);
        try r.to_client.waitFull();
        failing.fail.store(fail, .release);
        app.hub.close(b);
        try testing.expect(failing.fail.load(.acquire) < fail);
        failing.fail.store(0, .release);
        if (fail == 1) {
            try testing.expectEqual(.internal_error, (try r.receiveUntilEnd(b)).reset);
            try app.hub.until(b, .gone);
            try receiveOctets(&r, a, 200_000);
        } else {
            if (!end_read) {
                // The next frame of the client does it then.
                try r.conn.sendPing(&r.wire, @splat('p'));
                try r.send();
            }
            try receiveRest(&r);
            try app.hub.until(a, .gone);
            try app.hub.until(b, .gone);
        }
        try app.hub.expectRight();
    }
}

test "detached: one that the client resets has given its place to the request behind it" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{ .limits = .{ .max_concurrent_streams = 1 } });
    defer stop(&r, &app);
    const a = try open(&r, &app);
    try app.waitQuiet(0);
    r.conn.remote_settings.max_concurrent_streams = null;
    // In one flight: nobody can have been told of the end by then.
    try r.conn.sendRstStream(&r.wire, a, .cancel);
    const b = try ask(&r, "/events");
    const s = &r.seen[b / 2 % 16];
    while (s.status == 0 and s.reset == null) try r.receive();
    try testing.expectEqual(null, s.reset);
    try app.hub.until(b, .open);
    try app.hub.until(a, .gone);
    try app.hub.expectRight();
}

test "detached: a client that resets them faster than the hook is told gets no more than twice its streams" {
    var go: std.atomic.Value(bool) = .init(false);
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{ .limits = .{ .max_concurrent_streams = 1 } });
    defer stop(&r, &app);
    defer go.store(true, .release);
    r.conn.remote_settings.max_concurrent_streams = null;
    app.hub.stall = &go;
    // The handler's task is in the hook with this, and nothing else can be told.
    const a = try ask(&r, "/events");
    try App.soon(&app.hub.stalls);
    try r.conn.sendRstStream(&r.wire, a, .cancel);
    const b = try ask(&r, "/events");
    const s = &r.seen[b / 2 % 16];
    while (s.status == 0 and s.reset == null) try r.receive();
    try testing.expectEqual(null, s.reset);
    try App.untilCount(&app.pool.busy, 1);
    // Two that are over and not told: the next has to wait.
    try r.conn.sendRstStream(&r.wire, b, .cancel);
    try testing.expectEqual(.refused_stream, (try r.receiveUntilEnd(try ask(&r, "/events"))).reset);
    go.store(true, .release);
    try app.hub.until(a, .gone);
    try app.hub.until(b, .gone);
    try app.waitQuiet(0);
    try expectServes(&r);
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
    // The client says nothing more, and hears our GOAWAY.
    try receiveRest(&r);
    try testing.expectEqual(1, r.goaways);
    try testing.expectEqual(.gone, app.hub.get(a).state);
}

test "detached: the peer's GOAWAY, and the last handler ends the connection as well" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const slow = try ask(&r, "/slow");
    try App.untilCount(&app.slow, 1);
    try r.conn.sendGoaway(&r.wire, .no_error, "");
    try ping(&r);
    for (&app.go) |*flag| flag.store(true, .release);
    try testing.expectEqual(5, (try r.receiveUntilEnd(slow)).octets);
    try receiveRest(&r);
    try testing.expectEqual(1, r.goaways);
}

test "detached: the peer's GOAWAY cuts nothing that comes behind it" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    try expectServes(&r);
    try app.waitQuiet(0);
    // In one batch: nothing is open at the stream error, which the first stream makes long after its end by depending
    // on itself, and the request behind it still has its body to come.
    try r.conn.sendGoaway(&r.wire, .no_error, "");
    try h2.encodePriority(testing.allocator, &r.wire, 1, .{ .exclusive = false, .dependency = 1, .weight = 0 });
    const id = try r.request("POST", "/took", false);
    try ping(&r);
    try r.conn.sendData(&r.wire, id, "12345", true);
    try r.send();
    try testing.expectEqual(5, (try r.receiveUntilEnd(id)).octets);
    try receiveRest(&r);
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
            fn run(h: *Hub, id: u62, done: *std.atomic.Value(bool)) void {
                while (!done.load(.acquire)) h.push(id, 300) catch |err| switch (err) {
                    error.WouldBlock => std.Thread.yield() catch {},
                    else => return,
                };
            }
        };
        var done: std.atomic.Value(bool) = .init(false);
        var threads: [4]std.Thread = undefined;
        var n: usize = 0;
        defer {
            done.store(true, .release);
            for (threads[0..n]) |t| t.join();
        }
        while (n < ids.len) : (n += 1) threads[n] = try std.Thread.spawn(.{}, Sender.run, .{ &app.hub, ids[n], &done });
        try r.to_client.waitFull();
        r.to_server.end(.closed);
        r.to_client.end(.cut);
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
    try start(&r, &app, .{ .end_read = false }); // with it the connection ends as well
    defer stop(&r, &app);
    const a = try open(&r, &app);
    const b = try open(&r, &app);
    r.to_client.end(.cut);
    for (0..sending.patience_ms) |_| {
        app.hub.push(a, 10) catch |err| if (err != error.WouldBlock) break;
        try testing.io.sleep(nap, .awake);
    } else return error.NeverSo;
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

test "detached: a client that says GOAWAY, reads slowly and goes on sending has the whole of its last answer" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    const length = 600_000;
    const Big = struct {
        fn handler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const some: [10_000]u8 = @splat('x');
            for (0..length / some.len) |_| try rw.writeAll(&some);
        }
    };
    var pool: Pool = .{};
    try pool.start();
    defer pool.stop();
    var server = Server.init(io, gpa, .{
        .handler = Big.handler,
        .enable_h2c = true,
        .h2_dispatcher = .{ .ctx = &pool, .spawn = Pool.spawn },
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    // What the client has not read stays with the server.
    try std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&@as(c_int, 4096)));
    var bufs: [2][4096]u8 = undefined;
    var in = stream.reader(io, &bufs[0]);
    var out = stream.writer(io, &bufs[1]);

    var conn: h2.Connection = .init(gpa, .client, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try conn.sendPreface(&wire);
    try conn.sendWindowUpdate(&wire, 0, 1 << 30);
    _ = try conn.startStream(&wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "t" },
    }, true);
    try conn.sendGoaway(&wire, .no_error, "");
    var events: std.ArrayList(h2.Event) = .empty;
    defer events.deinit(gpa);
    var octets: usize = 0;
    var ended = false;
    while (!ended) {
        try out.interface.writeAll(wire.items);
        try out.interface.flush();
        wire.clearRetainingCapacity();
        const bytes = try in.interface.peekGreedy(1);
        try conn.recv(bytes, &wire, &events);
        in.interface.toss(bytes.len);
        for (events.items) |*ev| {
            switch (ev.*) {
                .data => |d| {
                    octets += d.data.len;
                    ended = ended or d.end_stream;
                },
                .stream_reset => return error.TestUnexpectedResult,
                else => {},
            }
            ev.deinit(gpa);
        }
        events.clearRetainingCapacity();
        // The last of it is in the server's socket by now, and nobody reads there.
        if (octets > length / 2 and !ended) {
            try io.sleep(nap, .awake);
            try conn.sendPing(&wire, @splat('p'));
        }
    }
    try testing.expectEqual(length, octets);
}
