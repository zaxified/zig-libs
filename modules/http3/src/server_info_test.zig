// SPDX-License-Identifier: MIT

//! The figures of a connection for a handler (`ServerConnection.infoOf`): who answers, when, and what a
//! question does not do.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const harness = @import("server_harness.zig");
const session = @import("session.zig");
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const SocketModel = harness.both[1];
const second = harness.second;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const Conn = Rig(StreamsTransport).Conn;

const patient: session.Limits = .{ .stuck_reader = 0, .body_timeout = 0 };

const Probe = struct {
    entered: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    /// What the last handler got: the window, or one of the two below.
    window: std.atomic.Value(u64) = .init(unset),
    body_failed: std.atomic.Value(bool) = .init(false),

    const unset = std.math.maxInt(u64);
    const none = unset - 1;

    fn of(req: *Request) *Probe {
        return @ptrCast(@alignCast(req.context.?));
    }
};

fn get(comptime path: []const u8) [4]@TypeOf(harness.get[0]) {
    var f = harness.get;
    f[3].value = path;
    return f;
}

fn post(comptime path: []const u8) [4]@TypeOf(harness.post[0]) {
    var f = harness.post;
    f[3].value = path;
    return f;
}

/// `/ask` asks once and reads no body; `/many` asks twenty times; `/big` answers more than a client that
/// does not read takes; `/read` reads the body; `/both` reads the body and then asks.
fn Handlers(comptime T: type) type {
    return struct {
        fn run(req: *Request, rw: *ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            _ = p.entered.fetchAdd(1, .acq_rel);
            defer _ = p.left.fetchAdd(1, .acq_rel);
            const C = Rig(T).Conn;
            if (std.mem.eql(u8, req.path, "/ask")) {
                const info = try C.infoOf(req);
                p.window.store(if (info) |i| i.congestion_window else Probe.none, .release);
            } else if (std.mem.eql(u8, req.path, "/many")) {
                for (0..20) |_| if ((try C.infoOf(req)) == null and comptime @hasDecl(T, "info")) return error.NoFigures;
            } else if (std.mem.eql(u8, req.path, "/big")) {
                try rw.writer().splatByteAll('x', 200_000);
                return;
            } else {
                var buf: [64]u8 = undefined;
                const body = req.reader();
                while (true) {
                    const n = body.readSliceShort(&buf) catch {
                        p.body_failed.store(true, .release);
                        break;
                    };
                    if (n < buf.len) break;
                }
                if (std.mem.eql(u8, req.path, "/both")) {
                    const info = try C.infoOf(req);
                    p.window.store(if (info) |i| i.congestion_window else Probe.none, .release);
                }
            }
            try rw.writer().writeAll("ok");
        }
    };
}

/// The handler reads the body itself, as it comes.
fn streams(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

fn options(comptime T: type, p: *Probe) server.Options {
    return .{ .handler = Handlers(T).run, .context = p, .stream_request = streams };
}

test "a handler gets the figures of its connection; null over a transport that has none" {
    inline for (harness.both) |T| {
        var p: Probe = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = options(T, &p), .threads = true });
        defer r.deinit();
        if (@hasDecl(T, "info")) r.h.t(.server).figures.congestion_window = 4321;
        const id = try r.request(&get("/ask"), true);
        try r.until(&p.left, 1);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try testing.expectEqual(@as(u64, if (@hasDecl(T, "info")) 4321 else Probe.none), p.window.load(.acquire));
    }
}

test "each question is answered by a look taken after it, also between two looks" {
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = options(StreamsTransport, &p) });
    defer r.deinit();
    try r.run();
    const c = &r.conn;
    const t = r.h.t(.server);
    try testing.expect(!c.wanted());

    t.figures.congestion_window = 1;
    const wakes = r.wakes.load(.acquire);
    const a = c.askInfo().?;
    // The owner is told, once.
    try testing.expect(c.wanted());
    const b = c.askInfo().?;
    try testing.expectEqual(wakes + 1, r.wakes.load(.acquire));
    try testing.expect(c.takeInfo(a) == .wait);
    _ = r.drive();
    // A third one, after the answer and before the first two came for it.
    t.figures.congestion_window = 2;
    const late = c.askInfo().?;
    try testing.expectEqual(@as(u64, 1), c.takeInfo(a).info.congestion_window);
    try testing.expectEqual(@as(u64, 1), c.takeInfo(b).info.congestion_window);
    try testing.expect(c.takeInfo(late) == .wait);
    _ = r.drive();
    try testing.expectEqual(@as(u64, 2), c.takeInfo(late).info.congestion_window);
    // A question by itself sends nothing.
    try testing.expect(!try r.h.turn());
}

test "the connection goes while a handler waits: null, and no more questions" {
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = options(StreamsTransport, &p), .threads = true });
    defer r.deinit();
    _ = try r.request(&get("/ask"), true);
    const c = &r.conn;
    const w: harness.Watchdog = .start();
    // Turns until the handler runs, then none, so that its question stays open.
    while (p.entered.load(.acquire) == 0) {
        try r.within(&w);
        if (p.entered.load(.acquire) == 0) _ = try r.h.turn();
        if (p.entered.load(.acquire) == 0) _ = r.drive();
    }
    while (true) {
        try r.within(&w);
        c.gate.lock();
        const parked = c.gate.parked != 0;
        const done = p.left.load(.acquire) != 0;
        c.gate.unlock();
        if (parked or done) break;
        std.Thread.yield() catch {};
    }
    c.abandon();
    while (p.left.load(.acquire) == 0) {
        try r.within(&w);
        std.Thread.yield() catch {};
    }
    try testing.expectEqual(Probe.none, p.window.load(.acquire));
    try testing.expectEqual(@as(?u32, null), c.askInfo());
}

test "a canceled wait says so, once" {
    const io = testing.io;
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = options(StreamsTransport, &p) });
    defer r.deinit();
    try r.run();
    const Task = struct {
        fn run(c: *Conn) !void {
            try testing.expectError(error.Canceled, c.awaitInfo());
            // The request to cancel was used up.
            try testing.io.checkCancel();
        }
    };
    var task = try io.concurrent(Task.run, .{&r.conn});
    const w: harness.Watchdog = .start();
    while (true) {
        try r.within(&w);
        r.conn.gate.lock();
        const parked = r.conn.gate.parked != 0;
        r.conn.gate.unlock();
        if (parked) break;
        std.Thread.yield() catch {};
    }
    try task.cancel(io);
}

test "a handler on the thread that drives gets null after the stall timeout, as its read of the body fails" {
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    var o = options(StreamsTransport, &p);
    const Never = struct {
        fn spawn(_: ?*anyopaque, _: http.mux.Task) bool {
            return false;
        }
    };
    o.dispatcher = .{ .spawn = Never.spawn, .stall_timeout_ms = 50 };
    try r.init(.{ .options = o });
    defer r.deinit();
    const asks = try r.request(&get("/ask"), true);
    try r.run();
    try testing.expectEqual(Probe.none, p.window.load(.acquire));
    try testing.expectEqualStrings("ok", r.seen(asks).body.items);
    _ = try r.request(&post("/read"), false);
    try r.run();
    try testing.expect(p.body_failed.load(.acquire));
}

test "a request over another protocol has no figures" {
    const H = struct {
        fn run(req: *Request, rw: *ResponseWriter) anyerror!void {
            try rw.writer().writeAll(if ((try Conn.infoOf(req)) == null) "none" else "some");
        }
    };
    var got = try http.httptest.record(testing.allocator, .{ .handler = H.run }, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", .{});
    defer got.deinit();
    try testing.expect(std.mem.find(u8, got.raw, "none") != null);
}

const Waits = enum { answer, body };

/// Turns until the only handler waits for the client, or its request is over. A thread may be slow, also to wait again after
/// somebody woke all that wait, and time stands meanwhile.
fn settle(r: *Rig(StreamsTransport), what: Waits) !void {
    const c = &r.conn;
    const w: harness.Watchdog = .start();
    while (true) {
        try r.within(&w);
        for (0..20) |_| _ = try r.turn();
        c.gate.lock();
        defer c.gate.unlock();
        if (c.outs.items.len == 0) return;
        const o = c.outs.items[0];
        if (o.over or if (what == .body) o.awaits else o.room_wanted) return;
    }
}

/// The fake time at which the owner gave the only stream up, with or without somebody who asks all along.
fn givenUpAt(comptime what: Waits, asking: bool) !u64 {
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    var o = options(StreamsTransport, &p);
    o.max_staged_stream = 10_000;
    o.write_timeout = 60 * second;
    o.limits.body_timeout = 30 * second;
    o.limits.body_rate = 10;
    try r.init(.{ .options = o, .threads = true, .client = patient, .config = .{ .stream_buffer = 2048, .connection_buffer = 16 * 1024 } });
    defer r.deinit();
    r.h.end(.client).read = false;
    _ = switch (what) {
        .answer => try r.request(&get("/big"), true),
        .body => try r.request(&post("/read"), false),
    };
    r.h.tick = 0;
    try r.until(&p.entered, 1);
    const c = &r.conn;
    try settle(&r, what);
    // The client has all it gives credit for.
    for (0..200) |_| _ = try r.turn();
    const began = r.h.now;
    var asked: ?u32 = null;
    for (0..200) |_| {
        r.h.now += second;
        if (asking and asked == null) asked = c.askInfo();
        try settle(&r, what);
        if (asked) |n| if (c.takeInfo(n) != .wait) {
            asked = null;
        };
        const over = c.outs.items.len == 0 or c.outs.items[0].over;
        if (over) return (r.h.now - began) / second;
    }
    return error.NeverGivenUp;
}

test "questions keep no request alive: the clocks of the answer and of the body run as without them" {
    // The handler has a thread of its own, and between which two steps of the fake clock its waits begin is the
    // machine's doing: on a loaded runner the two runs of one case ended 32 and 34 s in (full CI, 2027-01-01). A
    // question that kept the request alive would keep it for as long as it is asked, which is all the 200 s here.
    const slack = 5;
    inline for (.{ Waits.answer, Waits.body }) |what| {
        const alone = try givenUpAt(what, false);
        const asked = try givenUpAt(what, true);
        try testing.expect(@max(alone, asked) - @min(alone, asked) <= slack);
    }
}

test "many questions beside many small answers, with an owner that sleeps: no wake-up is lost" {
    var p: Probe = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = options(StreamsTransport, &p), .threads = true });
    defer r.deinit();
    for (0..10) |_| {
        var ids: [8]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&get("/many"), true);
        const w: harness.Watchdog = .start();
        while (true) {
            try r.within(&w);
            var ended: u32 = 0;
            for (ids) |id| ended += @intFromBool(r.seen(id).ended);
            if (ended == ids.len) break;
            if (!try r.sleepyTurn()) std.Thread.yield() catch {};
        }
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
    }
}
