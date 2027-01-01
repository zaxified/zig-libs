// SPDX-License-Identifier: MIT

//! Tunnels whose handler has returned (`Server.Upgraded.leave`), over HTTP/2: who hears what, in which order, and that
//! nobody who sends waits for the client.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const sending = @import("h2_send_test.zig");
const Rig = sending.Rig;
const LeftTunnel = Server.LeftTunnel;

const nap: std.Io.Duration = .fromMilliseconds(1);

fn until(r: *Rig, flag: *const std.atomic.Value(bool)) !void {
    for (0..sending.patience_ms) |_| {
        if (flag.load(.acquire)) return;
        try r.io.sleep(nap, .awake);
    }
    return error.NeverSo;
}

/// One tunnel, and what its handler does besides leaving it.
const Tunnel = struct {
    io: std.Io = undefined,
    left: LeftTunnel = .{ .on_data = onData, .on_end = onEnd },
    /// Around every `send`, and taken by `on_end`, as the contract has it.
    lock: std.Io.Mutex = .init,
    over: bool = false,

    /// Every octet that came is the next of the pattern (`sending.octet`).
    right: bool = true,
    octets: usize = 0,
    heard: std.atomic.Value(usize) = .init(0),
    told: std.atomic.Value(u32) = .init(0),
    why: LeftTunnel.End = undefined,
    left_it: std.atomic.Value(bool) = .init(false),
    returned: std.atomic.Value(bool) = .init(false),
    /// `on_end` came while the handler was still there.
    too_early: bool = false,

    /// What `on_data` does with what comes.
    act: enum { echo, triple, swallow, end, reset } = .echo,
    /// What `triple` has said, three octets of the pattern for each that came.
    said: usize = 0,
    /// The client speaks in pieces of this many octets, and may end only between two. 0: anywhere.
    by: usize = 0,
    /// The handler reads one octet, and leaves only when this is set.
    hold: ?*std.atomic.Value(bool) = null,
    /// The handler stays after it left the tunnel until this is set.
    stay: ?*std.atomic.Value(bool) = null,
    fail: bool = false,
    refused: ?LeftTunnel.LeaveError = null,

    fn of(l: *LeftTunnel) *Tunnel {
        return @alignCast(@fieldParentPtr("left", l));
    }

    fn take(t: *Tunnel, bytes: []const u8) void {
        for (bytes, t.octets..) |b, at| t.right = t.right and b == sending.octet(at);
        t.octets += bytes.len;
    }

    fn onData(l: *LeftTunnel, bytes: []const u8) LeftTunnel.Next {
        const t = of(l);
        t.take(bytes);
        l.midway = t.by != 0 and t.octets % t.by != 0;
        t.heard.store(t.octets, .release);
        return switch (t.act) {
            .echo => if (l.reply(bytes)) |_| .proceed else |_| .reset,
            .triple => for (0..3) |_| {
                var some: [8000]u8 = undefined;
                for (some[0..bytes.len], t.said..) |*o, at| o.* = sending.octet(at);
                l.reply(some[0..bytes.len]) catch break .reset;
                t.said += bytes.len;
            } else .proceed,
            .swallow => .proceed,
            .end => .end,
            .reset => .reset,
        };
    }

    fn onEnd(l: *LeftTunnel, why: LeftTunnel.End) void {
        const t = of(l);
        t.lock.lockUncancelable(t.io);
        t.over = true;
        t.lock.unlock(t.io);
        t.why = why;
        t.too_early = !t.returned.load(.acquire);
        _ = t.told.fetchAdd(1, .release);
    }

    fn send(t: *Tunnel, bytes: []const u8) LeftTunnel.SendError!void {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        if (t.over) return error.Closed;
        return t.left.send(bytes);
    }

    fn waitTold(t: *Tunnel) !void {
        for (0..sending.patience_ms) |_| {
            if (t.told.load(.acquire) != 0) break;
            try t.io.sleep(nap, .awake);
        }
        // Nothing comes after it.
        try t.io.sleep(.fromMilliseconds(5), .awake);
        try testing.expectEqual(1, t.told.load(.acquire));
        try testing.expect(!t.too_early);
    }

    fn waitHeard(t: *Tunnel, n: usize) !void {
        for (0..sending.patience_ms) |_| {
            if (t.heard.load(.acquire) >= n) break;
            try t.io.sleep(nap, .awake);
        }
        try testing.expectEqual(n, t.heard.load(.acquire));
        try testing.expect(t.right);
    }
};

/// Tunnels at `/<n>`, and `/took` answers a request with the number of its body's octets, so that a test sees that the
/// connection goes on.
const App = struct {
    tunnels: [12]Tunnel = @splat(.{}),
    pool: Pool = .{},
    handlers: std.atomic.Value(u32) = .init(0),

    /// What `/long` answers with.
    const long_len = 300_000;

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const a: *App = @ptrCast(@alignCast(req.context.?));
        if (req.connect_protocol == null) {
            if (std.mem.eql(u8, req.path, "/long")) {
                var some: [1000]u8 = undefined;
                for (0..long_len / some.len) |i| {
                    for (&some, i * some.len..) |*b, at| b.* = sending.octet(at);
                    try rw.writeAll(&some);
                }
                return;
            }
            const n = try req.reader().discardRemaining();
            for (0..n) |at| try rw.writeAll(&.{sending.octet(at)});
            return;
        }
        _ = a.handlers.fetchAdd(1, .acq_rel);
        defer _ = a.handlers.fetchSub(1, .acq_rel);
        const t = &a.tunnels[try std.fmt.parseInt(usize, req.path[1..], 10)];
        try rw.upgrade(req.connect_protocol.?);
        const up = req.upgraded(rw).?;
        if (t.hold) |flag| {
            // Some of what came lies in the reader, the rest in the connection.
            const first = try up.reader.takeByte();
            t.take(&.{first});
            while (!flag.load(.acquire)) try std.Io.sleep(testing.io, nap, .awake);
        }
        up.leave(&t.left) catch |err| {
            t.refused = err;
            return;
        };
        t.left_it.store(true, .release);
        // (Set before it is so: the next lines touch the tunnel no more.)
        const stay = t.stay;
        const fail = t.fail;
        if (stay) |flag| while (!flag.load(.acquire)) try std.Io.sleep(testing.io, nap, .awake);
        t.returned.store(true, .release);
        if (fail) return error.Broken;
    }
};

/// Three threads, and a queue that `full` closes.
const Pool = struct {
    lock: std.Io.Mutex = .init,
    queue: [64]h2_server.Task = undefined,
    len: usize = 0,
    done: bool = false,
    full: std.atomic.Value(bool) = .init(false),
    /// Tasks taken and not ended.
    busy: std.atomic.Value(u32) = .init(0),
    threads: [3]std.Thread = undefined,

    fn start(p: *Pool) !void {
        for (&p.threads) |*t| t.* = try std.Thread.spawn(.{}, run, .{p});
    }

    fn stop(p: *Pool) void {
        p.lock.lockUncancelable(testing.io);
        p.done = true;
        p.lock.unlock(testing.io);
        for (&p.threads) |t| t.join();
    }

    fn run(p: *Pool) void {
        while (true) {
            p.lock.lockUncancelable(testing.io);
            const task: ?h2_server.Task = if (p.len == 0) null else p.queue[0];
            if (task != null) {
                @memmove(p.queue[0 .. p.len - 1], p.queue[1..p.len]);
                p.len -= 1;
            }
            const done = p.done;
            p.lock.unlock(testing.io);
            if (task) |t| {
                t.func(t.ctx);
                _ = p.busy.fetchSub(1, .release);
            } else if (done) return else testing.io.sleep(.fromMicroseconds(100), .awake) catch return;
        }
    }

    fn spawn(ctx: ?*anyopaque, task: h2_server.Task) bool {
        const p: *Pool = @ptrCast(@alignCast(ctx.?));
        p.lock.lockUncancelable(testing.io);
        defer p.lock.unlock(testing.io);
        if (p.full.load(.acquire) or p.len == p.queue.len) return false;
        p.queue[p.len] = task;
        p.len += 1;
        _ = p.busy.fetchAdd(1, .acquire);
        return true;
    }
};

const names: []const []const u8 = &.{ "connect-udp", "x-echo" };

fn start(r: *Rig, app: *App, extra: struct { settings: ?h2.Settings = null, handlers: u32 = 2, draining: ?*std.atomic.Value(bool) = null }) !void {
    const options: h2_server.Options = .{
        .handler = App.handler,
        .context = app,
        .connect_protocols = names,
        .dispatcher = .{ .ctx = &app.pool, .spawn = Pool.spawn, .max_concurrent_handlers = extra.handlers },
        .draining = extra.draining,
    };
    try app.pool.start();
    for (&app.tunnels) |*t| t.io = testing.io;
    if (extra.settings) |s| try r.startWith(options, s, null) else try r.start(options);
}

fn stop(r: *Rig, app: *App) void {
    r.stop();
    app.pool.stop();
}

fn open(r: *Rig, n: usize) !u31 {
    var path: [8]u8 = undefined;
    const id = try r.conn.startStream(&r.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "x-echo" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = try std.mem.print(&path, "/{d}", .{n}) },
        .{ .name = ":authority", .value = "t" },
    }, false);
    try r.send();
    const s = &r.seen[id / 2];
    while (s.status == 0 and s.reset == null) try r.receive();
    try testing.expectEqual(200, s.status);
    return id;
}

/// The octets `from..from + n` of the pattern into the tunnel.
fn say(r: *Rig, id: u31, from: usize, n: usize, end: bool) !void {
    var data: [8000]u8 = undefined;
    for (data[0..n], from..) |*o, at| o.* = sending.octet(at);
    try r.conn.sendData(&r.wire, id, data[0..n], end);
    try r.send();
}

fn receiveOctets(r: *Rig, id: u31, n: usize) !void {
    const s = &r.seen[id / 2];
    while (s.octets < n and !s.ended and s.reset == null) try r.receive();
    try testing.expectEqual(n, s.octets);
    try testing.expect(s.right);
}

/// The connection serves an ordinary request.
fn expectServes(r: *Rig) !void {
    const id = try r.request("POST", "/took", false);
    try r.conn.sendData(&r.wire, id, "12345", true);
    try r.send();
    const s = try r.receiveUntilEnd(id);
    try testing.expectEqual(5, s.octets);
}

test "left: twelve tunnels hold no handler, each hears its own octets, and a request is served beside them" {
    var app: App = .{};
    var r: Rig = undefined;
    // One handler at a time: a tunnel that kept its handler would be the only one.
    try start(&r, &app, .{ .handlers = 1 });
    defer stop(&r, &app);
    var ids: [12]u31 = undefined;
    for (&ids, 0..) |*id, n| id.* = try open(&r, n);
    for (0..3) |round| {
        for (ids) |id| try say(&r, id, round * 100, 100, false);
        for (ids) |id| try receiveOctets(&r, id, (round + 1) * 100);
    }
    try expectServes(&r);
    try testing.expectEqual(0, app.handlers.load(.acquire));
    for (ids, &app.tunnels) |id, *t| {
        try say(&r, id, 300, 1, true);
        const s = try r.receiveUntilEnd(id);
        try testing.expect(s.ended and s.reset == null);
        try testing.expectEqual(301, s.octets);
        try t.waitTold();
        try testing.expectEqual(.peer_ended, t.why);
    }
}

test "left: what the client sent before comes first, from the handler's reader and from the connection, and its window back" {
    var go: std.atomic.Value(bool) = .init(false);
    var app: App = .{};
    app.tunnels[0].hold = &go;
    app.tunnels[0].act = .swallow;
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const id = try open(&r, 0);
    for (0..3) |i| try say(&r, id, i * 8000, 8000, false);
    try expectServes(&r); // the server has read all of it
    go.store(true, .release);
    try app.tunnels[0].waitHeard(24_000);
    // Far more than a stream's window: each octet is given back as it is taken.
    for (3..60) |i| {
        while (r.conn.stream(id).?.send_window < 8000) try r.receive();
        while (r.conn.conn_send_window < 8000) try r.receive();
        try say(&r, id, i * 8000, 8000, false);
    }
    try app.tunnels[0].waitHeard(480_000);
}

test "left: a client that ended or reset its side before the handler left: the tunnel is over at once, and on_end waits for the handler" {
    for ([_]bool{ false, true }) |resets| {
        var go: std.atomic.Value(bool) = .init(false);
        var app: App = .{};
        const t = &app.tunnels[0];
        t.hold = &go;
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        const id = try open(&r, 0);
        try say(&r, id, 0, 100, !resets);
        if (resets) {
            try r.conn.sendRstStream(&r.wire, id, .cancel);
            try r.send();
        }
        try expectServes(&r);
        go.store(true, .release);
        if (resets) {
            for (0..sending.patience_ms) |_| {
                if (app.handlers.load(.acquire) == 0) break;
                try r.io.sleep(nap, .awake);
            }
            try testing.expectEqual(error.Closed, t.refused.?);
            try testing.expectEqual(0, t.told.load(.acquire));
        } else {
            try t.waitTold();
            try testing.expectEqual(.peer_ended, t.why);
            try testing.expectEqual(100, t.octets);
            // Its answer goes out before our end: all but the octet the handler took for itself.
            const s = try r.receiveUntilEnd(id);
            try testing.expect(s.ended);
            try testing.expectEqual(99, s.octets);
        }
        try expectServes(&r);
    }
}

test "left: the end comes only after the handler, whoever brings it" {
    const Ends = enum { client_ends, client_resets, octets_end, we_end };
    for (std.enums.values(Ends)) |ends| {
        var go: std.atomic.Value(bool) = .init(false);
        var app: App = .{};
        const t = &app.tunnels[0];
        t.stay = &go;
        t.act = if (ends == .octets_end) .end else .swallow;
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        const id = try open(&r, 0);
        try until(&r, &t.left_it);
        switch (ends) {
            .client_ends, .octets_end => try say(&r, id, 0, 10, ends == .client_ends),
            .client_resets => {
                try r.conn.sendRstStream(&r.wire, id, .cancel);
                try r.send();
            },
            .we_end => try testing.expect(t.left.end()),
        }
        try expectServes(&r);
        try testing.expectEqual(0, t.told.load(.acquire));
        try testing.expectError(error.Closed, t.left.send("x"));
        try testing.expect(!t.left.end());
        go.store(true, .release);
        if (ends == .we_end) {
            try expectServes(&r);
            while (app.handlers.load(.acquire) != 0) try r.io.sleep(nap, .awake);
            try expectServes(&r);
            try testing.expectEqual(0, t.told.load(.acquire));
        } else {
            try t.waitTold();
            try testing.expectEqual(@as(LeftTunnel.End, switch (ends) {
                .client_ends => .peer_ended,
                .client_resets => .reset,
                else => .ended,
            }), t.why);
        }
    }
}

test "left: on_data, end and reset say how the stream ends, and the connection goes on" {
    const Case = struct { how: enum { data_end, data_reset, end, reset, handler }, code: h2.ErrorCode, ended: bool, why: ?LeftTunnel.End };
    for ([_]Case{
        .{ .how = .data_end, .code = .no_error, .ended = true, .why = .ended },
        .{ .how = .data_reset, .code = .cancel, .ended = false, .why = .ended },
        .{ .how = .end, .code = .no_error, .ended = true, .why = null },
        .{ .how = .reset, .code = .cancel, .ended = false, .why = null },
        .{ .how = .handler, .code = .cancel, .ended = false, .why = .reset },
    }) |case| {
        var app: App = .{};
        const t = &app.tunnels[0];
        t.act = switch (case.how) {
            .data_end => .end,
            .data_reset => .reset,
            else => .swallow,
        };
        t.fail = case.how == .handler;
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        const id = try open(&r, 0);
        try until(&r, &t.returned);
        switch (case.how) {
            .data_end, .data_reset => try say(&r, id, 0, 10, false),
            .end => try testing.expect(t.left.end()),
            .reset => try testing.expect(t.left.reset()),
            .handler => {},
        }
        const s = &r.seen[id / 2];
        while (s.reset == null) try r.receive();
        try testing.expectEqual(case.code, s.reset.?);
        try testing.expectEqual(case.ended, s.ended);
        if (case.why) |why| {
            try t.waitTold();
            try testing.expectEqual(why, t.why);
        }
        try expectServes(&r);
        if (case.why == null) {
            try testing.expectError(error.Closed, t.left.send("x"));
            try testing.expect(!t.left.end());
            try testing.expectEqual(0, t.told.load(.acquire));
        }
    }
}

test "left: once a tunnel is over no call of it reaches the connection, which may be gone" {
    var never: LeftTunnel = .{ .on_data = Tunnel.onData, .on_end = Tunnel.onEnd };
    try testing.expectError(error.Closed, never.send("before leave"));
    try testing.expect(!never.end());

    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    {
        defer stop(&r, &app);
        for (app.tunnels[0..3], 0..) |*t, n| {
            _ = try open(&r, n);
            try until(&r, &t.returned);
        }
        try testing.expect(app.tunnels[0].left.end());
        try testing.expect(app.tunnels[1].left.reset());
    }
    try testing.expectEqual(1, app.tunnels[2].told.load(.acquire));
    for (app.tunnels[0..3]) |*t| {
        try testing.expectError(error.Closed, t.left.send("x"));
        try testing.expect(!t.left.end());
        try testing.expect(!t.left.reset());
    }
}

test "left: a client that ends before it said anything ended in order, whatever the tunnel's memory was used for before" {
    var app: App = .{};
    const t = &app.tunnels[0];
    t.left.midway = true;
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    try say(&r, id, 0, 0, true);
    const s = try r.receiveUntilEnd(id);
    try testing.expect(s.ended and s.reset == null);
    try t.waitTold();
}

test "left: what on_data answers a client that reads nothing keeps nobody from reading the client" {
    var app: App = .{};
    const t = &app.tunnels[0];
    t.act = .triple;
    var r: Rig = undefined;
    try start(&r, &app, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer stop(&r, &app);
    try r.conn.sendWindowUpdate(&r.wire, 0, 1 << 20);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    try say(&r, id, 0, 8000, false);
    try r.to_client.waitFull();
    // 96 000 octets of answers wait behind that: more than the connection's own task may leave staged for others.
    for (1..5) |i| try say(&r, id, i * 8000, 8000, false);
    try t.waitHeard(40_000);
    try receiveOctets(&r, id, 120_000);
    try expectServes(&r);
}

test "left: a client that ends in the middle of something is answered with a reset, between two with an end" {
    for ([_]bool{ false, true }) |cut| {
        var app: App = .{};
        const t = &app.tunnels[0];
        t.act = .swallow;
        t.by = 10;
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        const id = try open(&r, 0);
        try until(&r, &t.returned);
        try say(&r, id, 0, 15, false);
        try t.waitHeard(15);
        try say(&r, id, 15, if (cut) 4 else 5, true);
        try t.waitTold();
        try testing.expectEqual(.peer_ended, t.why);
        const s = &r.seen[id / 2];
        while (!s.ended and s.reset == null) try r.receive();
        try testing.expectEqual(!cut, s.ended);
        try testing.expectEqual(@as(?h2.ErrorCode, if (cut) .cancel else null), s.reset);
        try expectServes(&r);
    }
}

test "left: a send takes all of its octets or none, and never waits for a client that reads nothing" {
    var app: App = .{};
    const t = &app.tunnels[0];
    t.act = .swallow;
    var r: Rig = undefined;
    try start(&r, &app, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    // The connection has room for 65535 octets, and what is under way for 8 KiB.
    var data: [1000]u8 = undefined;
    var sent: usize = 0;
    while (true) {
        for (&data, sent..) |*o, at| o.* = sending.octet(at);
        t.send(&data) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            break;
        };
        sent += data.len;
    }
    try testing.expectEqual(65_000, sent);
    try r.to_client.waitFull(); // who writes now waits, and it is none of us
    // The server reads on, more than the pipe holds.
    for (0..4) |i| try say(&r, id, i * 8000, 8000, false);
    try t.waitHeard(32_000);
    try receiveOctets(&r, id, sent);
    // Room again, and what was refused is not in it.
    try r.conn.sendWindowUpdate(&r.wire, 0, 1 << 20);
    try expectServes(&r);
    for (&data, sent..) |*o, at| o.* = sending.octet(at);
    try t.send(&data);
    try receiveOctets(&r, id, sent + data.len);
}

test "left: what waits for a connection is bounded, whatever its windows allow" {
    var app: App = .{};
    const t = &app.tunnels[0];
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    var data: [5000]u8 = undefined;
    var sent: usize = 0;
    while (sent < 1 << 20) {
        for (&data, sent..) |*o, at| o.* = sending.octet(at);
        t.send(&data) catch break;
        sent += data.len;
    }
    // One batch at the writer and one behind it, each of 128 KiB at the most, and what has gone through already.
    try testing.expect(sent >= 128 * 1024 - data.len and sent <= 2 * 128 * 1024 + 64 * 1024);
    try receiveOctets(&r, id, sent);
}

test "left: a tunnel sends while a handler sends, and neither is kept by the other" {
    var app: App = .{};
    const t = &app.tunnels[0];
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    const Sender = struct {
        thread: ?std.Thread = null,
        done: std.atomic.Value(bool) = .init(false),
        sent: usize = 0,

        fn run(s: *@This(), tunnel: *Tunnel) void {
            var data: [100]u8 = undefined;
            while (!s.done.load(.acquire)) {
                for (&data, s.sent..) |*o, at| o.* = sending.octet(at);
                if (tunnel.send(&data)) |_| s.sent += data.len else |_| std.Thread.yield() catch {};
            }
        }

        fn end(s: *@This()) void {
            s.done.store(true, .release);
            if (s.thread) |th| th.join();
            s.thread = null;
        }
    };
    var sender: Sender = .{};
    sender.thread = try std.Thread.spawn(.{}, Sender.run, .{ &sender, t });
    defer sender.end();
    for (0..3) |_| {
        const before = r.seen[id / 2].octets;
        const long = try r.request("GET", "/long", true);
        try r.send();
        const s = try r.receiveUntilEnd(long);
        try testing.expect(s.right and s.reset == null);
        try testing.expectEqual(App.long_len, s.octets);
        // (On a machine with much to do the sender's turn may come only now.)
        while (r.seen[id / 2].octets == before) try r.receive();
    }
    sender.end();
    try receiveOctets(&r, id, sender.sent);
}

test "left: an upgrade over HTTP/1.1 keeps its handler, and nothing of it has changed" {
    const Keeps = struct {
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const t: *Tunnel = @ptrCast(@alignCast(req.context.?));
            try rw.upgrade("x-echo");
            const up = req.upgraded(rw).?;
            try testing.expectError(error.Unsupported, up.leave(&t.left));
            try up.writer.writeAll(try up.reader.take(5));
        }
    };
    var t: Tunnel = .{};
    var in: std.Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: x-echo\r\n\r\nhello");
    var out_buf: [1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var head: [1024]u8 = undefined;
    var bufs: [3][512]u8 = undefined;
    Server.serveStream(.{ .handler = Keeps.handler, .context = &t }, &in, &out, .{ .head = &head, .request_body = &bufs[0], .response_body = &bufs[1], .chunk = &bufs[2] });
    try testing.expect(std.mem.startsWith(u8, out.buffered(), "HTTP/1.1 101 "));
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\nhello"));
    try testing.expectEqual(0, t.told.load(.acquire));
}

test "left: a dispatcher that is full has nobody to send: nothing is taken, and an end leaves with the next octets" {
    var app: App = .{};
    const t = &app.tunnels[0];
    t.act = .swallow;
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    app.pool.full.store(true, .release);
    while (app.pool.busy.load(.acquire) != 0) try r.io.sleep(nap, .awake);
    try testing.expectError(error.WouldBlock, t.send("lost"));
    try testing.expect(t.left.end());
    try r.conn.sendPing(&r.wire, @splat('p'));
    try r.send();
    const s = try r.receiveUntilEnd(id);
    try testing.expect(s.ended);
    try testing.expectEqual(0, s.octets);
}

test "left: the end of the connection is told to every tunnel, while others send" {
    for (0..20) |_| {
        var app: App = .{};
        var r: Rig = undefined;
        try start(&r, &app, .{});
        defer stop(&r, &app);
        for (0..4) |n| _ = try open(&r, n);
        const Sender = struct {
            fn run(t: *Tunnel) void {
                while (true) t.send("octets") catch |err| switch (err) {
                    error.WouldBlock => std.Thread.yield() catch {},
                    error.Closed => return,
                };
            }
        };
        var senders: [4]std.Thread = undefined;
        for (&senders, app.tunnels[0..4]) |*th, *t| th.* = try std.Thread.spawn(.{}, Sender.run, .{t});
        try r.to_client.waitFull();
        r.to_server.end(.closed);
        r.to_client.end(.cut);
        for (&senders) |th| th.join();
        for (app.tunnels[0..4]) |*t| {
            try t.waitTold();
            try testing.expectEqual(.closed, t.why);
        }
    }
}

test "left: a connection that drains ends with its last tunnel, also when we end it" {
    var draining: std.atomic.Value(bool) = .init(false);
    var app: App = .{};
    const t = &app.tunnels[0];
    var r: Rig = undefined;
    try start(&r, &app, .{ .draining = &draining });
    defer stop(&r, &app);
    const id = try open(&r, 0);
    try until(&r, &t.returned);
    draining.store(true, .release);
    try say(&r, id, 0, 10, false);
    try receiveOctets(&r, id, 10);
    try testing.expect(t.left.end());
    _ = try r.receiveUntilEnd(id);
    // The next frame finds nothing open: the server leaves.
    try r.conn.sendPing(&r.wire, @splat('p'));
    try r.send();
    while (true) r.receive() catch break;
    try testing.expect(r.to_client.closed);
}

test "left: only the protocols named are taken, in any case, and only they are announced" {
    var app: App = .{};
    var r: Rig = undefined;
    try start(&r, &app, .{});
    defer stop(&r, &app);
    for ([_]struct { name: []const u8, status: u16 }{
        .{ .name = "websocket", .status = 501 },
        .{ .name = "connect-ip", .status = 501 },
        .{ .name = "X-Echo", .status = 200 },
        .{ .name = "connect-udp", .status = 200 },
    }, 0..) |case, n| {
        var path: [8]u8 = undefined;
        const id = try r.conn.startStream(&r.wire, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":protocol", .value = case.name },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = try std.mem.print(&path, "/{d}", .{n}) },
            .{ .name = ":authority", .value = "t" },
        }, false);
        try r.send();
        const s = &r.seen[id / 2];
        while (s.status == 0 and s.reset == null) try r.receive();
        try testing.expectEqual(case.status, s.status);
    }
    try testing.expect(r.conn.remote_settings.enable_connect_protocol);
}
