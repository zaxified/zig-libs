// SPDX-License-Identifier: MIT

//! `h2_server.Options.priorities` (RFC 9218): what is started and sent first,
//! what a PRIORITY_UPDATE may say, and that whoever waits for a more urgent
//! response stops waiting.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const sending = @import("h2_send_test.zig");
const Rig = sending.Rig;

fn get(path: []const u8, value: ?[]const u8) [5]hpack.Field {
    return .{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
        if (value) |v| .{ .name = "priority", .value = v } else .{ .name = "x-none", .value = "" },
    };
}

// ── the frame ───────────────────────────────────────────────────────────────

/// A server's side of a connection whose client opened stream 1, with room for
/// `max` streams.
fn accepted(max: ?u32, wire: *std.ArrayList(u8), events: *std.ArrayList(h2.Event)) !h2.Connection {
    const gpa = testing.allocator;
    var client: h2.Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var c: h2.Connection = .init(gpa, .server, .{ .settings = .{ .max_concurrent_streams = max }, .priority_updates = true });
    errdefer c.deinit();
    try client.sendPreface(wire);
    _ = try client.startStream(wire, &get("/", null), true);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try c.recv(wire.items, &out, events);
    drop(events);
    wire.clearRetainingCapacity();
    return c;
}

fn drop(events: *std.ArrayList(h2.Event)) void {
    for (events.items) |*ev| ev.deinit(testing.allocator);
    events.clearRetainingCapacity();
}

test "PRIORITY_UPDATE: of an open request an event, of a later one kept until it comes, of one that is over nothing" {
    const gpa = testing.allocator;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var events: std.ArrayList(h2.Event) = .empty;
    defer events.deinit(gpa);
    var c = try accepted(100, &wire, &events);
    defer c.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try h2.encodePriorityUpdate(gpa, &wire, 1, .{ .urgency = 1, .incremental = true });
    try h2.encodePriorityUpdate(gpa, &wire, 5, .{ .urgency = 6 });
    try h2.encodePriorityUpdate(gpa, &wire, 3, .{ .urgency = 2 });
    try h2.encodePriorityUpdate(gpa, &wire, 5, .{ .urgency = 0 });
    try c.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    try testing.expectEqual(@as(u31, 1), events.items[0].priority_update.stream_id);
    try testing.expectEqual(@as(u3, 1), events.items[0].priority_update.priority.urgency);
    try testing.expect(events.items[0].priority_update.priority.incremental);
    drop(&events);
    try testing.expectEqual(@as(usize, 2), c.early.items.len);
    // 3 was passed over: it cannot come any more.
    try testing.expectEqual(@as(u3, 0), c.takePriority(5).?.urgency);
    try testing.expectEqual(@as(usize, 0), c.early.items.len);
    try testing.expect(c.takePriority(5) == null);

    // Stream 1 is over: nothing said, nothing kept.
    wire.clearRetainingCapacity();
    try c.sendHeaders(&out, 1, &.{.{ .name = ":status", .value = "204" }}, true);
    try h2.encodePriorityUpdate(gpa, &wire, 1, .{ .urgency = 0 });
    try c.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 0), events.items.len);
    try testing.expectEqual(@as(usize, 0), c.early.items.len);
}

test "PRIORITY_UPDATE: what is no such frame ends the connection, a value that does not parse is ignored" {
    const gpa = testing.allocator;
    const Case = struct { stream: u31 = 0, payload: []const u8, err: ?anyerror };
    for ([_]Case{
        .{ .payload = "\x00\x00\x00\x03u=1", .err = null },
        .{ .payload = "\x00\x00\x00\x03", .err = null },
        .{ .payload = "\x00\x00\x00\x03u=", .err = null },
        .{ .payload = "\x00\x00\x00\x01u=", .err = null },
        .{ .stream = 1, .payload = "\x00\x00\x00\x03u=1", .err = error.ProtocolError },
        .{ .payload = "\x00\x00\x03", .err = error.FrameSizeError },
        .{ .payload = "\x00\x00\x00\x00u=1", .err = error.ProtocolError },
        .{ .payload = "\x00\x00\x00\x02u=1", .err = error.ProtocolError }, // a push stream
    }) |case| {
        errdefer std.debug.print("case {any}\n", .{case});
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        var c = try accepted(100, &wire, &events);
        defer c.deinit();
        const head = try (h2.FrameHeader{ .length = @intCast(case.payload.len), .frame_type = .priority_update, .flags = 0, .stream_id = case.stream }).encode();
        try wire.appendSlice(gpa, &head);
        try wire.appendSlice(gpa, case.payload);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        if (case.err) |err| {
            try testing.expectError(err, c.recv(wire.items, &out, &events));
            try testing.expectEqual(.connection, c.violation.?.scope);
        } else {
            try c.recv(wire.items, &out, &events);
            try testing.expectEqual(@as(usize, 0), events.items.len);
        }
        // To a client it is always wrong (RFC 9218 §7.1).
        var client: h2.Connection = .init(gpa, .client, .{});
        defer client.deinit();
        var hello: std.ArrayList(u8) = .empty;
        defer hello.deinit(gpa);
        try h2.encodeSettings(gpa, &hello, .{});
        try h2.encodePriorityUpdate(gpa, &hello, 1, .{});
        try testing.expectError(error.ProtocolError, client.recv(hello.items, &out, &events));
        drop(&events);
    }
}

test "PRIORITY_UPDATE: requests that wait count against the limit of streams, and at most 32 are kept" {
    const gpa = testing.allocator;
    for ([_]?u32{ 4, null }) |max| {
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        var c = try accepted(max, &wire, &events);
        defer c.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        // Stream 1 is open: three more.
        const n: u31 = if (max != null) 3 else 40;
        for (0..n) |i| try h2.encodePriorityUpdate(gpa, &wire, @intCast(3 + 2 * i), .{ .urgency = 1 });
        // One more word about one of them is no other stream.
        try h2.encodePriorityUpdate(gpa, &wire, 3, .{ .urgency = 2 });
        try c.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(usize, @min(n, 32)), c.early.items.len);
        wire.clearRetainingCapacity();
        try h2.encodePriorityUpdate(gpa, &wire, 201, .{});
        if (max == null) try c.recv(wire.items, &out, &events) else try testing.expectError(error.ProtocolError, c.recv(wire.items, &out, &events));
    }
}

// ── which request starts ────────────────────────────────────────────────────

const Order = struct {
    text: [32]u8 = undefined,
    len: usize = 0,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const o: *Order = @ptrCast(@alignCast(req.context.?));
        o.text[o.len] = req.path[1];
        o.len += 1;
        try rw.writeAll("ok");
    }
};

test "priorities: the most urgent request starts first, equal ones as they came, one without a word at urgency 3; off, all as they came" {
    const gpa = testing.allocator;
    for ([_]bool{ true, false }) |on| {
        var client: h2.Connection = .init(gpa, .client, .{});
        defer client.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try client.sendPreface(&wire);
        try h2.encodePriorityUpdate(gpa, &wire, 11, .{ .urgency = 0 }); // of /f, before it
        for ([_]struct { []const u8, ?[]const u8 }{
            .{ "/a", "u=5" }, .{ "/b", null },  .{ "/c", "u=1" },    .{ "/d", null },       .{ "/e", "u=3, i" },
            .{ "/f", "u=7" }, .{ "/g", "u=0" }, .{ "/h", "u=3, i" }, .{ "/i", "nonsense" }, .{ "/j", "" },
        }) |r| _ = try client.startStream(&wire, &get(r[0], r[1]), true);
        try h2.encodePriorityUpdate(gpa, &wire, 13, .{ .urgency = 6 }); // of /g, after it
        var in: std.Io.Reader = .fixed(wire.items);
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var order: Order = .{};
        h2_server.serveStream(gpa, &in, &out.writer, null, .{ .handler = Order.handler, .context = &order, .priorities = on });
        try testing.expectEqualStrings(if (on) "fcbdijehag" else "abcdefghij", order.text[0..order.len]);
    }
}

// ── whose DATA goes out ─────────────────────────────────────────────────────

/// `/<n>`: n octets in one write, of which the framer keeps the last piece (at
/// most 16 KiB) for one of its own.
const Body = struct {
    octets: [100_000]u8 = undefined,
    ended: std.atomic.Value(usize) = .init(0),

    fn init(b: *Body) void {
        for (&b.octets, 0..) |*o, at| o.* = sending.octet(at);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const b: *Body = @ptrCast(@alignCast(req.context.?));
        defer _ = b.ended.fetchAdd(1, .release);
        const n = try std.fmt.parseInt(usize, req.path[1..], 10);
        try rw.writeAll(b.octets[0..n]);
        try rw.flush();
    }
};

/// Room of the connection as a new one has it.
const first_window = 65_535;

fn open(r: *Rig, path: []const u8, value: ?[]const u8) !u31 {
    const id = try r.conn.startStream(&r.wire, &get(path, value), true);
    try r.send();
    return id;
}

fn octets(r: *const Rig, id: u31) usize {
    return r.seen[id / 2].octets;
}

fn receivedAll(r: *const Rig) usize {
    var n: usize = 0;
    for (r.seen) |s| n += s.octets;
    return n;
}

/// Room for `n` octets more on the connection, and until they are here.
fn grant(r: *Rig, n: u31) !void {
    const before = receivedAll(r);
    try r.conn.sendWindowUpdate(&r.wire, 0, n);
    try r.send();
    while (receivedAll(r) < before + n) try r.receive();
}

/// Octet by octet, until `id` got one: its handler waits for room from now on,
/// and whoever else did still does.
fn until(r: *Rig, id: u31) !void {
    const before = octets(r, id);
    for (0..sending.patience_ms) |_| {
        try grant(r, 1);
        if (octets(r, id) != before) return;
    }
    return error.NeverItsTurn;
}

test "priorities: the more urgent response takes the room there is, the other goes on behind it" {
    for ([_]bool{ false, true }) |by_frame| {
        var body: Body = .{};
        body.init();
        var r: Rig = undefined;
        try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true }, .{ .initial_window_size = 1 << 30 }, null);
        defer r.stop();
        const low = try open(&r, "/90000", "u=5");
        while (octets(&r, low) < first_window) try r.receive();
        const high = try open(&r, "/60000", if (by_frame) "u=6" else "u=1");
        if (by_frame) {
            try h2.encodePriorityUpdate(testing.allocator, &r.wire, high, .{ .urgency = 1 });
            try r.send();
        }
        try until(&r, high);
        const kept = octets(&r, low);
        const had = octets(&r, high);
        for (1..4) |i| {
            try grant(&r, 5000);
            try testing.expectEqual(kept, octets(&r, low));
            try testing.expectEqual(had + i * 5000, octets(&r, high));
        }
        // Between two writes of its handler the other one may have a turn, so
        // only the end is certain from here.
        try grant(&r, @intCast(150_000 - receivedAll(&r)));
        for ([_]u31{ high, low }) |id| {
            const seen = try r.receiveUntilEnd(id);
            try testing.expect(seen.right and seen.ended);
        }
        try testing.expectEqual(@as(usize, 60_000), octets(&r, high));
    }
}

test "priorities: equal incremental responses take turns, equal others go one after the other" {
    for ([_]bool{ true, false }) |incremental| {
        var body: Body = .{};
        body.init();
        var r: Rig = undefined;
        try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true }, .{ .initial_window_size = 1 << 30 }, null);
        defer r.stop();
        const value = if (incremental) "i" else "u=3";
        const a = try open(&r, "/95000", value);
        while (octets(&r, a) < first_window) try r.receive();
        const b = try open(&r, "/95000", value);
        if (!incremental) {
            // Its head is here; when its handler asks for room it is behind `a`.
            while (r.seen[b / 2].status == 0) try r.receive();
            for (0..5) |_| try grant(&r, 2000);
            try testing.expectEqual(@as(usize, first_window + 10_000), octets(&r, a));
            try testing.expectEqual(@as(usize, 0), octets(&r, b));
            continue;
        }
        try until(&r, b);
        try until(&r, a);
        for (0..3) |_| {
            const had = [2]usize{ octets(&r, a), octets(&r, b) };
            try grant(&r, 1000);
            try testing.expectEqual([2]usize{ had[0], had[1] + 1000 }, .{ octets(&r, a), octets(&r, b) });
            try grant(&r, 1000);
            try testing.expectEqual([2]usize{ had[0] + 1000, had[1] + 1000 }, .{ octets(&r, a), octets(&r, b) });
        }
    }
}

test "priorities: a more urgent response without room of its own, or reset, holds nobody up" {
    for ([_]bool{ false, true }) |reset| {
        var body: Body = .{};
        body.init();
        var r: Rig = undefined;
        try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true }, .{ .initial_window_size = if (reset) 1 << 30 else 1000 }, null);
        defer r.stop();
        if (reset) {
            const low = try open(&r, "/90000", "u=5");
            while (octets(&r, low) < first_window) try r.receive();
            const high = try open(&r, "/20000", "u=0");
            try until(&r, high);
            try r.conn.sendRstStream(&r.wire, high, .cancel);
            try r.send();
            try grant(&r, @intCast(90_000 - octets(&r, low)));
            try testing.expect((try r.receiveUntilEnd(low)).ended);
            continue;
        }
        const high = try open(&r, "/5000", "u=0");
        while (octets(&r, high) < 1000) try r.receive();
        const low = try open(&r, "/5000", "u=7");
        try r.conn.sendWindowUpdate(&r.wire, low, 4000);
        try r.send();
        try testing.expect((try r.receiveUntilEnd(low)).ended);
        try testing.expectEqual(@as(usize, 1000), octets(&r, high));
        try r.conn.sendWindowUpdate(&r.wire, high, 4000);
        try r.send();
        try testing.expect((try r.receiveUntilEnd(high)).ended);
    }
}

test "priorities: the end of the connection ends the wait for a more urgent response" {
    var body: Body = .{};
    body.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true }, .{ .initial_window_size = 1 << 30 }, null);
    {
        defer r.stop();
        const low = try open(&r, "/90000", "u=5");
        while (octets(&r, low) < first_window) try r.receive();
        try until(&r, try open(&r, "/90000", "u=0"));
    }
    try testing.expectEqual(@as(usize, 2), body.ended.load(.acquire));
}

test "priorities: a client that gives no room ends the urgent response by its clock, and then the one that waited for it" {
    var body: Body = .{};
    body.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true }, .{ .initial_window_size = 1 << 30 }, 200);
    defer r.stop();
    // Urgent first here, so that the other never waits for the peer before.
    const high = try open(&r, "/90000", "u=0");
    while (octets(&r, high) < first_window) try r.receive();
    const low = try open(&r, "/90000", "u=5");
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), (try r.receiveUntilEnd(high)).reset);
    try testing.expectEqual(@as(?h2.ErrorCode, null), r.seen[low / 2].reset);
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), (try r.receiveUntilEnd(low)).reset);
}

/// Handlers as tasks of an `Io`, each of which can be canceled.
const Tasks = struct {
    io: std.Io,
    all: [4]std.Io.Future(void) = undefined,
    n: usize = 0,

    fn dispatcher(t: *Tasks) Server.H2Dispatcher {
        return .{ .ctx = t, .spawn = spawn, .max_concurrent_handlers = 4, .io = t.io };
    }

    fn spawn(ctx: ?*anyopaque, task: Server.H2Task) bool {
        const t: *Tasks = @ptrCast(@alignCast(ctx.?));
        if (t.n == t.all.len) return false;
        t.all[t.n] = t.io.concurrent(run, .{task}) catch return false;
        t.n += 1;
        return true;
    }

    fn run(task: Server.H2Task) void {
        task.func(task.ctx);
    }
};

test "priorities: a handler canceled by its deadline while it waits for a more urgent response resets its stream alone" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var tasks: Tasks = .{ .io = threaded.io() };
    var body: Body = .{};
    body.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = Body.handler, .context = &body, .priorities = true, .dispatcher = tasks.dispatcher() }, .{ .initial_window_size = 1 << 30 }, null);
    defer for (tasks.all[0..tasks.n]) |*t| t.await(tasks.io);
    defer r.stop();
    const low = try open(&r, "/90000", "u=5");
    while (octets(&r, low) < first_window) try r.receive();
    const high = try open(&r, "/20000", "u=0");
    try until(&r, high);
    // The first one spawned.
    tasks.all[0].cancel(tasks.io);
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), (try r.receiveUntilEnd(low)).reset);
    try grant(&r, @intCast(20_000 - octets(&r, high)));
    try testing.expect((try r.receiveUntilEnd(high)).ended);
}
