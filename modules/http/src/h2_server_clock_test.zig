// SPDX-License-Identifier: MIT

//! What `h2_server` does as time goes by and in what order it sends, played step by step: every handler goes as far
//! as it can before the client says the next thing (`h2_corpus_test.Coroutines`), and the clock is the test's. So
//! nothing here waits, and each run is the same.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const mux = @import("mux.zig");
const Server = @import("Server.zig");
const Coroutines = @import("h2_corpus_test.zig").Coroutines;
const Rig = @import("h2_send_test.zig").Rig;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const gpa = testing.allocator;

const second = std.time.ns_per_s;
const window = h2.default_initial_window_size;

/// A connection whose client is `script`: called each time the server waits for it, with `step` counted up. A step
/// that says nothing sends a PING, since clocks are looked at when something comes. `done` ends the connection.
const Play = struct {
    script: *const fn (p: *Play) anyerror!void,
    step: usize = 0,
    done: bool = false,
    /// The read this step answers fails, that one alone.
    lose: bool = false,
    failed: ?anyerror = null,
    options: h2_server.Options,
    waits: h2_server.Waits = .{},
    co: Coroutines = undefined,
    vtable: std.Io.VTable = undefined,
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    /// Of `wire`, what the server has.
    gone: usize = 0,
    /// With `hold_start`: the client's preface and SETTINGS, which the script
    /// then gives as it likes.
    start: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,
    seen: [64]Seen = @splat(.{}),
    goaway: ?h2.ErrorCode = null,
    from_server: Writer.Allocating,
    taken: usize = 0,
    reader: Reader,
    buffer: [32 * 1024]u8 = undefined,
    /// Handlers at `rest` wait here.
    go: std.Io.Semaphore = .{},
    /// What the handlers of a test note.
    notes: [4]usize = @splat(0),
    /// The name of the error a handler met. (Two optional errors compare wrong with the Debug backend of 0.17.1.)
    err: []const u8 = "",

    var clock_ns: i96 = 0;
    var clock_reads: usize = 0;
    /// The next wait of a handler for its peer is canceled, that one alone.
    var cancel_next: bool = false;
    /// The next connection's script sends the preface itself (`start`).
    var hold_start: bool = false;
    var inner: std.Io.VTable = undefined;

    const Seen = struct {
        /// Of the client.
        sent: usize = 0,
        status: u16 = 0,
        octets: usize = 0,
        ended: bool = false,
        reset: ?h2.ErrorCode = null,
    };

    fn now(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
        clock_reads += 1;
        return .fromNanoseconds(clock_ns);
    }

    fn futexWait(ctx: ?*anyopaque, ptr: *const u32, want: u32, timeout: std.Io.Timeout) std.Io.Cancelable!void {
        if (cancel_next) {
            cancel_next = false;
            return error.Canceled;
        }
        return inner.futexWait(ctx, ptr, want, timeout);
    }

    /// `handlers` 0: one after another on the connection's own task.
    fn run(p: *Play, options: h2_server.Options, handlers: u32, script: *const fn (p: *Play) anyerror!void) !void {
        return p.runWith(options, handlers, script, window);
    }

    /// `room`: what each response may bring before the client says more.
    fn runWith(p: *Play, options: h2_server.Options, handlers: u32, script: *const fn (p: *Play) anyerror!void, room: u32) !void {
        p.* = .{
            .script = script,
            .options = options,
            .conn = .init(gpa, .client, .{ .settings = .{ .initial_window_size = room } }),
            .from_server = .init(gpa),
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &p.buffer, .seek = 0, .end = 0 },
        };
        defer p.deinit();
        try p.conn.sendPreface(&p.wire);
        if (hold_start) {
            hold_start = false;
            std.mem.swap(std.ArrayList(u8), &p.wire, &p.start);
        }
        p.options.context = p;
        clock_ns = 0;
        clock_reads = 0;
        cancel_next = false;
        p.co.init(gpa);
        defer p.co.deinit();
        inner = p.co.io().vtable.*;
        p.vtable = inner;
        p.vtable.now = now;
        p.vtable.futexWait = futexWait;
        const io: std.Io = .{ .userdata = p.co.io().userdata, .vtable = &p.vtable };
        h2_server.test_clock = io;
        defer h2_server.test_clock = null;
        if (handlers != 0) p.options.dispatcher = .{ .ctx = &p.co, .spawn = Coroutines.spawn, .io = io, .max_concurrent_handlers = handlers };
        h2_server.serve(gpa, p.options, &p.reader, &p.from_server.writer);
        p.co.settle();
        if (p.failed) |err| {
            std.debug.print("step {d}\n", .{p.step});
            return err;
        }
        try p.take();
    }

    fn deinit(p: *Play) void {
        for (p.events.items) |*ev| ev.deinit(gpa);
        p.events.deinit(gpa);
        p.wire.deinit(gpa);
        p.start.deinit(gpa);
        p.from_server.deinit();
        p.conn.deinit();
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const p: *Play = @alignCast(@fieldParentPtr("reader", r));
        p.co.settle();
        if (p.gone == p.wire.items.len) {
            p.wire.clearRetainingCapacity();
            p.gone = 0;
            if (p.done or p.failed != null) return error.EndOfStream;
            p.turn() catch |err| {
                p.failed = err;
                return error.EndOfStream;
            };
            if (p.done and p.wire.items.len == 0) return error.EndOfStream;
            if (p.lose) {
                p.lose = false;
                return error.ReadFailed;
            }
        }
        const n = try w.write(limit.sliceConst(p.wire.items[p.gone..]));
        p.gone += n;
        return n;
    }

    fn turn(p: *Play) !void {
        try p.take();
        try p.script(p);
        p.step += 1;
        if (p.wire.items.len == 0 and !p.done and !p.lose) try p.conn.sendPing(&p.wire, @splat('p'));
    }

    /// What the server has said since the last time.
    fn take(p: *Play) !void {
        const new = p.from_server.written()[p.taken..];
        p.taken += new.len;
        try p.conn.recv(new, &p.wire, &p.events);
        for (p.events.items) |*ev| {
            switch (ev.*) {
                .headers => |hd| {
                    const s = p.on(hd.stream_id);
                    s.status = try std.fmt.parseInt(u16, hd.headers.fields[0].value, 10);
                    s.ended = s.ended or hd.end_stream;
                },
                .data => |d| {
                    const s = p.on(d.stream_id);
                    s.octets += d.data.len;
                    s.ended = s.ended or d.end_stream;
                },
                .stream_reset => |x| p.on(x.stream_id).reset = x.code,
                .goaway => |g| p.goaway = g.code,
                else => {},
            }
            ev.deinit(gpa);
        }
        p.events.clearRetainingCapacity();
    }

    fn on(p: *Play, id: u31) *Seen {
        return &p.seen[id / 2];
    }

    fn open(p: *Play, method: []const u8, path: []const u8, end: bool) !u31 {
        return p.conn.startStream(&p.wire, &.{
            .{ .name = ":method", .value = method },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = path },
            .{ .name = ":authority", .value = "t" },
        }, end);
    }

    fn webSocket(p: *Play, path: []const u8) !u31 {
        return p.conn.startStream(&p.wire, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":protocol", .value = "websocket" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = path },
            .{ .name = ":authority", .value = "t" },
        }, false);
    }

    fn connect(p: *Play) !u31 {
        return p.conn.startStream(&p.wire, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":authority", .value = "t:443" },
        }, false);
    }

    /// As much of `left` as the client may send now.
    fn pour(p: *Play, id: u31, left: *usize) !void {
        const st = p.conn.streams.getPtr(id).?;
        const n: usize = @intCast(@max(0, @min(@as(i64, @intCast(left.*)), p.conn.conn_send_window, st.send_window)));
        try p.send(id, n);
        left.* -= n;
    }

    /// `n` is within the client's credit. The octets of a stream tell their place (`count`).
    fn send(p: *Play, id: u31, n: usize) !void {
        const s = p.on(id);
        const end = s.sent + n;
        while (s.sent != end) {
            var some: [h2.default_max_frame_size]u8 = undefined;
            const len = @min(end - s.sent, some.len);
            for (some[0..len], s.sent..) |*b, at| b.* = octet(at);
            try p.conn.sendData(&p.wire, id, some[0..len], false);
            s.sent += len;
        }
    }

    fn octet(at: usize) u8 {
        return @intCast(at % 251);
    }

    /// How many octets come, each at its place, until the end.
    fn count(in: *Reader) !usize {
        var at: usize = 0;
        while (true) : (at += 1) {
            const b = in.takeByte() catch |err| return if (err == error.EndOfStream) at else err;
            if (b != octet(at)) return error.OutOfPlace;
        }
    }

    fn of(req: *const Server.Request) *Play {
        return @ptrCast(@alignCast(req.context.?));
    }

    /// The handler stays here until the script says `p.go.post(...)`.
    fn rest(p: *Play) void {
        p.go.waitUncancelable(p.co.io());
    }

    fn pass(ns: i96) void {
        clock_ns += ns;
    }
};

fn streamed(_: ?*anyopaque, preview: mux.RequestPreview) bool {
    return !std.mem.eql(u8, preview.path(), "/kept");
}

// ── tunnels ─────────────────────────────────────────────────────────────────

/// Opens the tunnel it is asked for, by WebSocket or by CONNECT.
fn accept(req: *Server.Request, rw: *Server.ResponseWriter) !*Reader {
    if (req.connect_protocol != null) {
        try rw.upgrade("websocket");
        return req.upgraded(rw).?.reader;
    }
    try rw.commitHead();
    return req.reader();
}

/// Reads its tunnel to the end.
fn tunnel(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const p = Play.of(req);
    const in = try accept(req, rw);
    p.notes[0] = Play.count(in) catch |err| {
        p.err = @errorName(err);
        return err;
    };
}

fn deafTunnel(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = try accept(req, rw);
    Play.of(req).rest();
}

test "a quiet tunnel owes the server nothing: `Waits.State.body` is false" {
    const T = struct {
        var by_connect: bool = false;

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = if (by_connect) try p.connect() else try p.webSocket("/"),
                1 => {
                    try testing.expectEqual(200, p.on(1).status);
                    const state = p.waits.state.load(.monotonic);
                    try testing.expect(state.open and !state.body);
                },
                else => p.done = true,
            }
        }
    };
    for ([_]bool{ false, true }) |by_connect| {
        errdefer std.debug.print("CONNECT: {}\n", .{by_connect});
        T.by_connect = by_connect;
        var p: Play = undefined;
        try p.run(.{ .handler = tunnel, .websocket = true, .allow_connect = true, .waits = &p.waits }, 2, T.script);
    }
}

test "a task that waits for the client of a CONNECT before the 2xx waits for a tunnel's octets after it" {
    const T = struct {
        var both: ?*const struct { p: *Play, in: *Reader } = null;

        fn read(_: *anyopaque) void {
            both.?.p.notes[0] = Play.count(both.?.in) catch 0;
        }
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            both = &.{ .p = p, .in = req.reader() };
            _ = Coroutines.spawn(&p.co, .{ .func = read, .ctx = p });
            p.rest();
            try rw.commitHead();
            p.rest();
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.connect(),
                1 => {
                    try testing.expect(p.waits.state.load(.monotonic).body);
                    p.go.post(p.co.io());
                    // Nothing of the client's between the 2xx and the look at it.
                    p.co.settle();
                    try testing.expect(!p.waits.state.load(.monotonic).body);
                    try p.send(1, 10);
                    try p.conn.sendData(&p.wire, 1, "", true);
                },
                2 => {
                    try testing.expectEqual(200, p.on(1).status);
                    try testing.expectEqual(10, p.notes[0]);
                    p.go.post(p.co.io());
                },
                else => p.done = true,
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .allow_connect = true, .waits = &p.waits }, 2, T.script);
}

test "what a tunnel carries has no limit of size" {
    const T = struct {
        const total = (1 << 20) + 100_000;
        var by_connect: bool = false;
        var left: usize = 0;

        fn script(p: *Play) !void {
            if (p.step == 0) {
                left = total;
                _ = if (by_connect) try p.connect() else try p.webSocket("/");
                return;
            }
            try testing.expectEqual(null, p.on(1).reset);
            if (left == 0) {
                p.done = true;
                return p.conn.sendData(&p.wire, 1, "", true);
            }
            try testing.expect(p.step < 1000);
            try p.pour(1, &left);
        }
    };
    for ([_]bool{ false, true }) |by_connect| {
        errdefer std.debug.print("CONNECT: {}\n", .{by_connect});
        T.by_connect = by_connect;
        var p: Play = undefined;
        try p.run(.{ .handler = tunnel, .websocket = true, .allow_connect = true }, 2, T.script);
        try testing.expectEqualStrings("", p.err);
        try testing.expectEqual(T.total, p.notes[0]);
        try testing.expect(p.on(1).ended);
    }
}

test "a tunnel is never late: neither quiet with a `body_rate`, nor with octets nobody reads and `max_unread`" {
    const T = struct {
        var by_connect: bool = false;
        var unread: bool = false;
        /// How often `Options.body_limits` was asked.
        var asked: u32 = 0;

        fn limits(_: ?*anyopaque, _: mux.RequestPreview) mux.BodyLimits {
            asked += 1;
            return .{};
        }

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    _ = if (by_connect) try p.connect() else try p.webSocket("/");
                    if (unread) try p.send(1, window);
                },
                1...4 => Play.pass(second),
                5 => {
                    try testing.expectEqual(null, p.on(1).reset);
                    try testing.expectEqual(200, p.on(1).status);
                    // The octets nobody reads hold up nobody.
                    try testing.expectEqual(window, p.conn.conn_send_window);
                    p.go.post(p.co.io());
                },
                else => p.done = true,
            }
        }
    };
    for ([_]bool{ false, true }) |by_connect| for ([_]bool{ false, true }) |unread| {
        errdefer std.debug.print("CONNECT: {}, unread {}\n", .{ by_connect, unread });
        T.by_connect = by_connect;
        T.unread = unread;
        T.asked = 0;
        var p: Play = undefined;
        try p.run(.{ .handler = if (unread) deafTunnel else tunnel, .websocket = true, .allow_connect = true, .body_limits = T.limits, .limits = .{
            .body_timeout = second,
            .body_rate = 1000,
            .max_unread = 0,
            .unread_timeout = second,
        } }, 2, T.script);
        // A tunnel's octets are no body: nobody is asked for its limits. A
        // CONNECT is a request with a body until its 2xx is out.
        try testing.expectEqual(@as(u32, if (by_connect) 1 else 0), T.asked);
    };
}

test "a CONNECT is a request with a body, under its limits, until a 2xx is out" {
    const T = struct {
        var answers: bool = false;
        var slow: bool = false;
        var left: usize = 0;

        /// Reads first, or says no and then reads.
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (answers) {
                rw.setStatus(403);
                try rw.commitHead();
            }
            const p = Play.of(req);
            p.notes[0] = Play.count(req.reader()) catch |err| {
                p.err = @errorName(err);
                return err;
            };
        }
        fn script(p: *Play) !void {
            if (p.step == 0) {
                left = 5000;
                _ = try p.connect();
            } else if (p.err.len != 0) {
                p.done = true;
            } else if (slow) {
                Play.pass(second);
            } else try p.pour(1, &left);
            try testing.expect(p.step < 5);
        }
    };
    for ([_]bool{ false, true }) |answers| for ([_]bool{ false, true }) |slow| {
        errdefer std.debug.print("answers {}, slow {}\n", .{ answers, slow });
        T.answers = answers;
        T.slow = slow;
        var p: Play = undefined;
        try p.run(.{ .handler = T.handler, .allow_connect = true, .max_body_bytes = 4000, .limits = .{ .body_timeout = 2 * second, .body_rate = 10 } }, 2, T.script);
        try testing.expectEqualStrings("ReadFailed", p.err);
        // It was too much, or too slow.
        try testing.expectEqual(@as(u16, if (answers) 403 else if (slow) 0 else 413), p.on(1).status);
        if (slow) try testing.expectEqual(.cancel, p.on(1).reset);
    };
}

test "what comes for a CONNECT before its 2xx stays in order and bounded, and holds up nobody once the tunnel is open" {
    const T = struct {
        var left: usize = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            p.rest();
            const in = try accept(req, rw);
            p.rest();
            p.notes[0] = try Play.count(in);
        }
        fn script(p: *Play) !void {
            const io = p.co.io();
            switch (p.step) {
                0 => {
                    left = 3 * window;
                    _ = try p.connect();
                    try p.pour(1, &left);
                },
                1...3 => {
                    // `max_unread` has no room for them, and the stream has none for more.
                    try testing.expectEqual(0, p.conn.conn_send_window);
                    try testing.expectEqual(2 * window, left);
                    if (p.step == 3) p.go.post(io);
                },
                4...6 => {
                    // The others may send again, this one not before its handler reads.
                    try testing.expectEqual(200, p.on(1).status);
                    try testing.expectEqual(window, p.conn.conn_send_window);
                    try p.pour(1, &left);
                    try testing.expectEqual(2 * window, left);
                    if (p.step == 6) p.go.post(io);
                },
                7...30 => {
                    try p.pour(1, &left);
                    if (left != 0) return;
                    try p.conn.sendData(&p.wire, 1, "", true);
                    p.done = true;
                },
                else => return error.StandsStill,
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .allow_connect = true, .limits = .{ .max_unread = 0 } }, 2, T.script);
    try testing.expectEqual(3 * window, p.notes[0]);
    try testing.expect(p.on(1).ended);
}

test "a tunnel ends with its client: by a reset of the stream, and with the connection" {
    const T = struct {
        var reset: bool = false;

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    _ = try p.connect();
                    try p.send(1, 10);
                },
                1 => if (reset) try p.conn.sendRstStream(&p.wire, 1, .cancel) else {
                    p.done = true;
                },
                else => {
                    try testing.expectEqualStrings("ReadFailed", p.err);
                    p.done = true;
                },
            }
        }
    };
    for ([_]bool{ false, true }) |reset| {
        T.reset = reset;
        var p: Play = undefined;
        try p.run(.{ .handler = tunnel, .allow_connect = true }, 2, T.script);
        try testing.expectEqualStrings("ReadFailed", p.err);
    }
}

test "a handler that goes on to read after its response was given up is told so at once" {
    const T = struct {
        /// The response ends by a wait that is canceled, or by a trailer field nobody would take.
        var by_trailer: bool = false;

        fn respond(rw: *Server.ResponseWriter) !void {
            const zeros: [8192]u8 = @splat('z');
            if (by_trailer) {
                const value: [70_000]u8 = @splat('t');
                try rw.writeAll("body");
                try rw.flush();
                return rw.endWithTrailers(&.{.{ .name = "x-long", .value = &value }});
            }
            Play.cancel_next = true;
            while (true) try rw.writeAll(&zeros);
        }
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            respond(rw) catch {
                p.notes[0] = 1;
            };
            // As one does before the next request of a connection.
            _ = req.reader().discardRemaining() catch {
                p.notes[0] += 1;
            };
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    _ = try p.open("POST", "/", false);
                    try p.send(1, 10);
                },
                1 => {
                    try testing.expectEqual(@as(h2.ErrorCode, if (by_trailer) .internal_error else .cancel), p.on(1).reset);
                    try testing.expectEqual(2, p.notes[0]);
                },
                else => p.done = true,
            }
        }
    };
    for ([_]bool{ false, true }) |by_trailer| {
        errdefer std.debug.print("trailer: {}\n", .{by_trailer});
        T.by_trailer = by_trailer;
        var p: Play = undefined;
        try p.run(.{ .handler = T.handler, .stream_request = streamed }, 2, T.script);
    }
}

test "who reads beside a write that is given up is told so at once" {
    const Kind = enum { connect, websocket, post };
    const T = struct {
        var kind: Kind = .connect;
        var both: struct { p: *Play, in: *Reader } = undefined;

        fn read(_: *anyopaque) void {
            _ = Play.count(both.in) catch {};
            both.p.notes[1] = 1;
        }
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            const in = if (kind == .post) in: {
                try rw.commitHead();
                break :in req.reader();
            } else try accept(req, rw);
            both = .{ .p = p, .in = in };
            try testing.expect(Coroutines.spawn(&p.co, .{ .func = read, .ctx = p }));
            p.rest();
            const w: *Writer = if (kind == .websocket) req.upgraded(rw).?.writer else rw.writer();
            Play.cancel_next = true;
            while (true) w.splatByteAll('z', 8192) catch break;
            p.notes[0] = 1;
            p.rest();
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = switch (kind) {
                    .connect => try p.connect(),
                    .websocket => try p.webSocket("/"),
                    .post => try p.open("POST", "/", false),
                },
                1 => {
                    try testing.expectEqual(0, p.notes[0]);
                    p.go.post(p.co.io());
                    p.co.settle();
                    // The client has said nothing since.
                    try testing.expectEqual(1, p.notes[0]);
                    try testing.expectEqual(1, p.notes[1]);
                },
                2 => {
                    try testing.expectEqual(.cancel, p.on(1).reset);
                    p.go.post(p.co.io());
                },
                else => p.done = true,
            }
        }
    };
    for (std.enums.values(Kind)) |kind| {
        errdefer std.debug.print("{t}\n", .{kind});
        T.kind = kind;
        var p: Play = undefined;
        try p.run(.{ .handler = T.handler, .websocket = true, .allow_connect = true, .stream_request = streamed }, 2, T.script);
    }
}

test "what a tunnel carries is not decoded, whatever `content-encoding` its CONNECT names" {
    const T = struct {
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.conn.startStream(&p.wire, &.{
                    .{ .name = ":method", .value = "CONNECT" },
                    .{ .name = ":authority", .value = "t:443" },
                    .{ .name = "content-encoding", .value = "gzip" },
                }, false),
                1 => {
                    try p.send(1, 100);
                    try p.conn.sendData(&p.wire, 1, "", true);
                },
                2 => {},
                else => p.done = true,
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = tunnel, .allow_connect = true, .max_decompressed_request_bytes = 1000 }, 2, T.script);
    try testing.expectEqualStrings("", p.err);
    try testing.expectEqual(200, p.on(1).status);
    try testing.expectEqual(100, p.notes[0]);
    try testing.expectEqual(null, p.on(1).reset);
}

// ── the clocks ──────────────────────────────────────────────────────────────

/// `/idle` leaves its body alone, `/some` takes 1000 octets of it, both until the script lets them go; the others read
/// all there is.
fn site(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const p = Play.of(req);
    if (std.mem.eql(u8, req.path, "/some")) try req.reader().discardAll(1000);
    if (std.mem.eql(u8, req.path, "/some") or std.mem.eql(u8, req.path, "/idle")) return p.rest();
    p.notes[0] = try Play.count(req.reader());
    try rw.writeAll("ok");
}

/// Lets every handler go, and ends.
fn letGo(p: *Play) void {
    for (0..8) |_| p.go.post(p.co.io());
    p.done = true;
}

test "unread_timeout: whom it is for when several leave octets unread" {
    const T = struct {
        const Case = enum { reset_by_client, took_all, tunnel, two };
        var case: Case = .two;

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    _ = switch (case) {
                        .tunnel => try p.webSocket("/idle"),
                        .took_all => try p.open("POST", "/some", false),
                        else => try p.open("POST", "/idle", false),
                    };
                    try p.send(1, if (case == .two) 30_000 else 1000);
                },
                1 => {
                    if (case == .reset_by_client) try p.conn.sendRstStream(&p.wire, 1, .cancel);
                    _ = try p.open("POST", "/idle", false);
                },
                2, 3, 4 => {
                    // As often as there is room, until there is none.
                    const room: usize = @intCast(p.conn.conn_send_window);
                    try p.send(3, @min(room, @as(usize, @intCast(p.conn.streams.getPtr(3).?.send_window))));
                    if (p.step == 4) try testing.expectEqual(0, room);
                },
                5 => Play.pass(second - 1),
                6 => {
                    for ([_]u31{ 1, 3 }) |id| try testing.expectEqual(null, p.on(id).reset);
                    Play.pass(1);
                },
                7 => {
                    // The first of two makes room for the second.
                    try testing.expectEqual(@as(?h2.ErrorCode, if (case == .two) .cancel else null), p.on(1).reset);
                    try testing.expectEqual(@as(?h2.ErrorCode, if (case == .two) null else .cancel), p.on(3).reset);
                    try testing.expect(p.conn.conn_send_window > window / 3);
                    letGo(p);
                },
                else => unreachable,
            }
        }

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            return if (req.connect_protocol != null) deafTunnel(req, rw) else site(req, rw);
        }
    };
    for ([_]T.Case{ .reset_by_client, .took_all, .tunnel, .two }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        T.case = case;
        var p: Play = undefined;
        try p.run(.{ .handler = T.handler, .websocket = true, .stream_request = streamed, .limits = .{
            .max_unread = if (case == .two) 10_000 else 0,
            .unread_timeout = second,
        } }, 3, T.script);
        try testing.expectEqual(null, p.goaway);
    }
}

test "the clock is asked only while a body is due" {
    const T = struct {
        const Case = enum { no_timeout, complete, too_long, due };
        var case: Case = .due;

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.open("GET", "/idle", true),
                1 => {
                    _ = try p.open("POST", "/kept", false);
                    try p.send(3, if (case == .too_long) 20 else 5);
                    if (case == .complete) try p.conn.sendData(&p.wire, 3, "", true);
                },
                2...4 => {
                    Play.pass(second);
                    // One that is too long, or whole, waits for its handler, and its client owes nothing.
                    const state = p.waits.state.load(.monotonic);
                    try testing.expectEqual(case == .due or case == .no_timeout, state.body);
                },
                else => {
                    try testing.expectEqual(case == .due, Play.clock_reads != 0);
                    letGo(p);
                },
            }
        }
    };
    for ([_]T.Case{ .no_timeout, .complete, .too_long, .due }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        T.case = case;
        var p: Play = undefined;
        try p.run(.{ .handler = site, .max_body_bytes = 10, .waits = &p.waits, .limits = .{
            .body_timeout = if (case == .no_timeout) 0 else 60 * second,
        } }, 1, T.script);
    }
}

test "body_timeout: the time of a read that failed counts, when the connection goes on" {
    const T = struct {
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    try p.send(try p.open("POST", "/read", false), 10);
                    try p.send(try p.open("POST", "/kept", false), 10);
                },
                // Without a dispatcher this is the first one's read of its body.
                1 => {
                    Play.pass(6 * second);
                    p.lose = true;
                },
                2 => {
                    try testing.expectEqual(null, p.on(3).reset);
                    Play.pass(6 * second);
                },
                else => {
                    try testing.expectEqual(.cancel, p.on(3).reset);
                    p.done = true;
                },
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = site, .stream_request = streamed, .limits = .{ .body_timeout = 10 * second } }, 0, T.script);
}

test "body_rate: a body that is too long is answered so, however slow it was" {
    const T = struct {
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    _ = try p.open("POST", "/kept", false);
                    try p.send(1, 50);
                },
                1 => {
                    Play.pass(2 * second);
                    try p.send(1, 60);
                },
                else => {
                    try testing.expectEqual(413, p.on(1).status);
                    try testing.expectEqual(null, p.on(1).reset);
                    p.done = true;
                },
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = site, .max_body_bytes = 100, .limits = .{ .body_timeout = second, .body_rate = 1000 } }, 1, T.script);
}

test "body_rate: the time a CONNECT waited before its 2xx is not held against the tunnel" {
    const T = struct {
        var reader: struct { in: *Reader, p: *Play, over: std.Io.Semaphore = .{} } = undefined;

        fn read(_: *anyopaque) void {
            const p = reader.p;
            p.notes[0] = Play.count(reader.in) catch |err| blk: {
                p.err = @errorName(err);
                break :blk 0;
            };
            reader.over.post(p.co.io());
        }
        /// One task reads, the other answers.
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            reader = .{ .in = req.reader(), .p = p };
            _ = Coroutines.spawn(&p.co, .{ .func = read, .ctx = p });
            p.rest();
            try rw.commitHead();
            reader.over.waitUncancelable(p.co.io());
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.connect(),
                1 => {
                    // It answers just before the server hears of the client again.
                    Play.pass(3 * second);
                    p.go.post(p.co.io());
                    p.co.settle();
                },
                2, 3 => {
                    try testing.expectEqual(200, p.on(1).status);
                    try testing.expectEqual(null, p.on(1).reset);
                },
                else => {
                    try p.send(1, 10);
                    try p.conn.sendData(&p.wire, 1, "", true);
                    p.done = true;
                },
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .allow_connect = true, .limits = .{ .body_timeout = 2 * second, .body_rate = 10 } }, 1, T.script);
    try testing.expectEqualStrings("", p.err);
    try testing.expectEqual(10, p.notes[0]);
    try testing.expect(p.on(1).ended);
}

test "body_rate: the time of a handler that stopped waiting for its body is its own" {
    const T = struct {
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            const in = req.reader();
            Play.cancel_next = true;
            try testing.expectError(error.ReadFailed, in.takeByte());
            p.notes[1] = 1;
            // It has other things to do, for a minute.
            p.rest();
            p.notes[0] = Play.count(in) catch |err| {
                p.err = @errorName(err);
                return err;
            };
            try rw.writeAll("ok");
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.open("POST", "/", false),
                1 => {
                    try testing.expectEqual(1, p.notes[1]);
                    Play.pass(60 * second);
                },
                2 => {
                    try testing.expectEqual(null, p.on(1).reset);
                    p.go.post(p.co.io());
                    p.co.settle();
                    try p.send(1, 100);
                    try p.conn.sendData(&p.wire, 1, "", true);
                },
                else => p.done = true,
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .stream_request = streamed, .limits = .{ .body_timeout = 10 * second, .body_rate = 10 } }, 1, T.script);
    try testing.expectEqualStrings("", p.err);
    try testing.expectEqual(100, p.notes[0]);
    try testing.expectEqual(200, p.on(1).status);
}

test "body_rate: a client that may send nothing is not late, also when the handler begins to wait only then" {
    const T = struct {
        var left: usize = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            p.rest();
            if (std.mem.eql(u8, req.path, "/full")) return p.rest();
            p.notes[0] = try Play.count(req.reader());
            try rw.writeAll("ok");
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    left = 1 << 24;
                    _ = try p.open("POST", "/", false);
                },
                1 => _ = try p.open("POST", "/full", false),
                2...9 => try p.pour(3, &left),
                10 => {
                    // The other one's octets have all the room of the connection.
                    try testing.expectEqual(0, p.conn.conn_send_window);
                    // The first of the two goes on.
                    p.go.post(p.co.io());
                    p.co.settle();
                    Play.pass(60 * second);
                },
                11 => {
                    try testing.expectEqual(null, p.on(1).reset);
                    letGo(p);
                },
                else => {},
            }
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .stream_request = streamed, .limits = .{
        .body_timeout = 10 * second,
        .body_rate = 10,
        .max_unread = 0,
    } }, 2, T.script);
}

test "waits: without a dispatcher the connection does not read while a handler runs" {
    const T = struct {
        fn handler(req: *Server.Request, _: *Server.ResponseWriter) anyerror!void {
            const p = Play.of(req);
            p.notes[0] = 1 + @as(usize, @intFromBool(p.waits.state.load(.monotonic).reading));
        }
        fn script(p: *Play) !void {
            try testing.expect(p.waits.state.load(.monotonic).reading);
            if (p.step == 0) _ = try p.open("GET", "/", true) else p.done = true;
        }
    };
    var p: Play = undefined;
    try p.run(.{ .handler = T.handler, .waits = &p.waits }, 0, T.script);
    try testing.expectEqual(1, p.notes[0]);
}

// ── the end, and the order ──────────────────────────────────────────────────

test "a connection that the server claims as it goes idle says GOAWAY and returns" {
    const T = struct {
        fn script(_: *Play) !void {
            return error.StillReads;
        }
    };
    for ([_]u32{ 0, 1 }) |handlers| {
        var server: Server = .init(testing.io, gpa, .{ .handler = site });
        defer server.deinit();
        var control: Server.ConnControl = .{ .server = &server, .stream = undefined, .state = .init(.closing) };
        var p: Play = undefined;
        try p.run(.{ .handler = site, .control = &control }, handlers, T.script);
        try testing.expectEqual(.no_error, p.goaway);
    }
}

/// `/<n>`: n octets.
fn long(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const some: [1000]u8 = @splat('l');
    for (0..try std.fmt.parseInt(usize, req.path[1..], 10) / some.len) |_| try rw.writeAll(&some);
}

test "priorities: a turn is the stream's place among those in order, and a count among those in parts, however old the connection" {
    const T = struct {
        /// How many requests came before.
        const before = 20;
        const a = 2 * before + 1;
        const b = a + 2;
        const Case = enum { said_and_not, not_and_said, in_parts };
        var case: Case = .in_parts;

        fn ask(p: *Play, path: []const u8, value: []const u8) !void {
            const fields = [_]hpack.Field{
                .{ .name = ":method", .value = "GET" },  .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = path },     .{ .name = ":authority", .value = "t" },
                .{ .name = "priority", .value = value },
            };
            _ = try p.conn.startStream(&p.wire, fields[0..if (value.len == 0) 4 else 5], true);
        }
        fn script(p: *Play) !void {
            if (p.step < before) return ask(p, "/1000", "");
            const said = [2]usize{ p.on(a).octets, p.on(b).octets };
            switch (p.step - before) {
                0 => {
                    try testing.expect(p.on(a - 2).ended);
                    try p.conn.sendWindowUpdate(&p.wire, 0, before * 1000);
                    try ask(p, "/200000", switch (case) {
                        .said_and_not => "u=3",
                        .not_and_said => "",
                        .in_parts => "i",
                    });
                    try ask(p, "/200000", switch (case) {
                        .said_and_not => "",
                        .not_and_said => "u=3",
                        .in_parts => "i",
                    });
                },
                1...6 => |n| {
                    // One octet at a time, so that each is a turn.
                    if (n != 1) p.notes[@intFromBool(said[1] != p.notes[3])] += 1;
                    p.notes[3] = said[1];
                    try p.conn.sendWindowUpdate(&p.wire, 0, 1);
                },
                else => {
                    if (case == .in_parts) {
                        try testing.expect(p.notes[0] >= 2 and p.notes[1] >= 2);
                    } else {
                        try testing.expectEqual(0, said[1]);
                        try testing.expectEqual(window + 6, said[0]);
                    }
                    p.done = true;
                },
            }
        }
    };
    for ([_]T.Case{ .said_and_not, .not_and_said, .in_parts }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        T.case = case;
        var p: Play = undefined;
        try p.runWith(.{ .handler = long, .priorities = true }, 2, T.script, 1 << 30);
    }
}

test "priorities: the end of an urgent stream's own room lets the next one go at once" {
    const T = struct {
        fn ask(p: *Play, value: []const u8) !void {
            _ = try p.conn.startStream(&p.wire, &.{
                .{ .name = ":method", .value = "GET" },  .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = "/9000" },  .{ .name = ":authority", .value = "t" },
                .{ .name = "priority", .value = value },
            }, true);
        }
        fn script(p: *Play) !void {
            switch (p.step) {
                0 => try ask(p, "u=5"),
                1 => try ask(p, "u=1"),
                2 => {
                    try testing.expectEqual(1000, p.on(1).octets);
                    try testing.expectEqual(1000, p.on(3).octets);
                    // The less urgent one is asked first, and waits for the other.
                    try p.conn.sendWindowUpdate(&p.wire, 1, 1000);
                    try p.conn.sendWindowUpdate(&p.wire, 3, 1000);
                },
                else => {
                    try testing.expectEqual(2000, p.on(3).octets);
                    try testing.expectEqual(2000, p.on(1).octets);
                    p.done = true;
                },
            }
        }
    };
    var p: Play = undefined;
    try p.runWith(.{ .handler = long, .priorities = true }, 2, T.script, 1000);
}

test "priorities: a response without room asks again when the client says something, not all the time, while others wait for it" {
    // Threads and pipes: over one thread the handler would never let go of it.
    var waits: h2_server.Waits = .{};
    var r: Rig = undefined;
    try r.startWith(.{ .handler = long, .priorities = true, .waits = &waits }, .{ .initial_window_size = 1 << 30 }, null);
    defer r.stop();
    const T = struct {
        fn ask(rig: *Rig, path: []const u8, value: []const u8) !u31 {
            defer rig.send() catch {};
            return rig.conn.startStream(&rig.wire, &.{
                .{ .name = ":method", .value = "GET" },  .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = path },     .{ .name = ":authority", .value = "t" },
                .{ .name = "priority", .value = value },
            }, true);
        }
    };
    const low = try T.ask(&r, "/200000", "u=5");
    while (r.seen[low / 2].octets < window) try r.receive();
    const high = try T.ask(&r, "/200000", "u=1");
    // Octet by octet: from its first one on it has the room, and the other waits for it.
    while (r.seen[high / 2].octets == 0) {
        const had = r.seen[low / 2].octets;
        try r.conn.sendWindowUpdate(&r.wire, 0, 1);
        try r.send();
        while (r.seen[high / 2].octets == 0 and r.seen[low / 2].octets == had) try r.receive();
    }
    const before = waits.starved.load(.monotonic);
    const questions = 20;
    for (0..questions) |_| {
        const acks = r.acks;
        try r.conn.sendPing(&r.wire, @splat('p'));
        try r.send();
        while (r.acks == acks) try r.receive();
    }
    try testing.expect(waits.starved.load(.monotonic) -% before <= 2 * questions);
}

test "max_streams_per_connection: with a handler at work the cap is said at once, streams above it are refused, and the connection ends with the handler" {
    const T = struct {
        const Case = enum {
            /// The peer opens no more than it may have had on their way.
            stops,
            /// It goes on opening streams.
            goes_on,
        };
        var case: Case = .stops;

        fn script(p: *Play) !void {
            switch (p.step) {
                // One handler that stays.
                0 => _ = try p.open("GET", "/idle", true),
                // The second and the third stream: the cap.
                1 => {
                    _ = try p.open("GET", "/first", true);
                    _ = try p.open("GET", "/first", true);
                },
                2 => {
                    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), p.goaway);
                    try testing.expectEqual(@as(u16, 200), p.on(3).status);
                    try testing.expectEqual(@as(u16, 200), p.on(5).status);
                    try testing.expectEqual(@as(u16, 0), p.on(1).status);
                    // Ten times as many more as it may have open at once.
                    for (0..40) |_| _ = try p.open("GET", "/first", true);
                },
                3 => {
                    for (0..40) |i| {
                        const id: u31 = @intCast(7 + 2 * i);
                        try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), p.on(id).reset);
                        try testing.expectEqual(@as(u16, 0), p.on(id).status);
                    }
                    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), p.goaway);
                    if (case == .goes_on) _ = try p.open("GET", "/first", true);
                    // The handler that stayed may go: in the one case the
                    // connection ends with it, in the other it has ended.
                    p.go.post(p.co.io());
                },
                // The handler ends while the server reads; what the read
                // brings (a PING) is the last thing this connection takes.
                4 => if (case == .goes_on) return error.ReadAfterTheEnd,
                else => return error.ReadAfterTheEnd,
            }
        }
    };
    for ([_]T.Case{ .stops, .goes_on }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        T.case = case;
        var p: Play = undefined;
        try p.run(.{ .handler = site, .limits = .{ .max_streams_per_connection = 3, .max_concurrent_streams = 4 } }, 4, T.script);
        // The session ended by itself: the script never said `done`.
        try testing.expect(!p.done);
        try testing.expectEqual(@as(usize, if (case == .stops) 5 else 4), p.step);
        switch (case) {
            .stops => {
                try testing.expectEqual(@as(?h2.ErrorCode, .no_error), p.goaway);
                try testing.expectEqual(@as(u16, 200), p.on(1).status);
            },
            .goes_on => {
                try testing.expectEqual(@as(?h2.ErrorCode, .enhance_your_calm), p.goaway);
                try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), p.on(87).reset);
            },
        }
    }
}

test "max_streams_per_connection without a dispatcher: a peer that always has the next request ready while a handler waits for its credit does not put the cap off" {
    const T = struct {
        fn script(p: *Play) !void {
            // Every response waits for credit, and the octets that bring it
            // bring the next request too: a handler reads the connection
            // itself, so there is never a moment without a request to serve.
            switch (p.step) {
                0 => _ = try p.open("GET", "/first", true),
                1...3 => {
                    // The third stream is the cap, and its handler is at work.
                    try testing.expectEqual(@as(?h2.ErrorCode, if (p.step == 3) .no_error else null), p.goaway);
                    const before: u31 = @intCast(2 * p.step - 1);
                    try testing.expectEqual(before + 2, try p.open("GET", "/first", true));
                    try p.conn.sendWindowUpdate(&p.wire, before, 2);
                },
                else => return error.ReadAfterTheEnd,
            }
        }
    };
    var p: Play = undefined;
    try p.runWith(.{ .handler = site, .limits = .{ .max_streams_per_connection = 3 } }, 0, T.script, 0);
    try testing.expect(!p.done);
    try testing.expectEqual(@as(usize, 4), p.step);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), p.goaway);
    for ([_]u31{ 1, 3, 5 }) |id| {
        try testing.expectEqual(@as(u16, 200), p.on(id).status);
        try testing.expectEqual(@as(usize, 2), p.on(id).octets);
        try testing.expect(p.on(id).ended);
    }
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), p.on(7).reset);
}

test "max_streams_per_connection: a response left open is the last stream too: the connection ends when `on_detached_idle` closes it, not with the peer's next word" {
    const T = struct {
        var id: u64 = 0;
        /// A shutdown that begins while the handler runs, in place of the cap.
        var drains: bool = false;
        var draining: std.atomic.Value(bool) = .init(false);
        var play: *Play = undefined;
        /// What the client has read when the hook, which may wait long, runs.
        var said: ?h2.ErrorCode = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            id = req.stream_id.?;
            try rw.writeAll("ok");
            try rw.flush();
            rw.detach();
            if (drains) draining.store(true, .monotonic);
        }

        fn idle(_: ?*anyopaque, d: mux.Detached) mux.IdleVerdict {
            play.take() catch return .close;
            said = play.goaway;
            d.close(@intCast(id));
            d.flush() catch {};
            return .proceed;
        }

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => _ = try p.open("GET", "/left-open", true),
                else => return error.ReadAfterTheEnd,
            }
        }
    };
    for ([_]bool{ false, true }) |drains| {
        errdefer std.debug.print("drains: {}\n", .{drains});
        T.drains = drains;
        T.draining.store(false, .monotonic);
        T.said = null;
        var p: Play = undefined;
        T.play = &p;
        try p.run(.{ .handler = T.handler, .on_detached_idle = T.idle, .draining = &T.draining, .limits = .{
            .max_streams_per_connection = if (drains) 100 else 1,
        } }, 0, T.script);
        try testing.expect(!p.done);
        try testing.expectEqual(@as(?h2.ErrorCode, .no_error), T.said);
        try testing.expectEqual(@as(?h2.ErrorCode, .no_error), p.goaway);
        try testing.expectEqual(@as(usize, 2), p.on(1).octets);
        try testing.expect(p.on(1).ended);
    }
}

test "head_timeout: a header block that comes an octet at a time ends the connection, and only the time reads waited for that block counts" {
    const T = struct {
        const Case = enum {
            /// The first frame of a head, a part at a time, for the whole limit.
            trickled,
            /// HEADERS without END_HEADERS is whole; CONTINUATION never is.
            continuation,
            /// One second less than the limit, twice: the second head begins
            /// in the batch that ends the first.
            in_time,
            /// No limit: ten times as long.
            off,
            /// As `trickled`, and the server begins to drain while the read
            /// that finds the head late waits.
            draining,
            /// As `trickled`, with a handler of another stream at work all
            /// the while: the connection ends all the same, at once.
            busy,
        };
        var case: Case = .trickled;
        var draining: std.atomic.Value(bool) = .init(false);
        /// What the client holds back: the head of stream 3, then that of 5.
        var held: std.ArrayList(u8) = .empty;
        var first_len: usize = 0;
        var at: usize = 0;
        var timeouts: usize = 0;
        var other_errors: usize = 0;

        fn onError(_: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
            if (kind == .timed_out and err != null and err.? == error.HeadTimeout) timeouts += 1 else other_errors += 1;
        }

        fn head(p: *Play, path: []const u8) !void {
            _ = try p.conn.startStream(&held, &.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = path },
                .{ .name = ":authority", .value = "t" },
            }, true);
        }

        /// The next `n` octets of what is held back.
        fn give(p: *Play, n: usize) !void {
            try p.wire.appendSlice(gpa, held.items[at..][0..n]);
            at += n;
        }

        fn script(p: *Play) !void {
            const times: i96 = if (case == .off) 10 else 1;
            switch (p.step) {
                0 => _ = try p.open("GET", if (case == .busy) "/idle" else "/first", true),
                // A long time with no header block open, and the block begins at
                // the end of a read that waited as long: neither is its time.
                1 => Play.pass(100 * second),
                2 => {
                    try testing.expectEqual(@as(u16, if (case == .busy) 0 else 200), p.on(1).status);
                    try head(p, "/a/path/long/enough/to/come/in/parts");
                    first_len = held.items.len;
                    try testing.expect(first_len > 9 + 8);
                    if (case == .continuation) {
                        // The same block as HEADERS with one octet of it and
                        // CONTINUATION with the rest.
                        const block = try gpa.dupe(u8, held.items[9..]);
                        defer gpa.free(block);
                        held.clearRetainingCapacity();
                        try held.appendSlice(gpa, &.{ 0, 0, 1, 0x1, 0x1, 0, 0, 0, 3, block[0] });
                        const rest: u24 = @intCast(block.len - 1);
                        try held.appendSlice(gpa, &.{ @intCast(rest >> 16), @intCast((rest >> 8) & 0xff), @intCast(rest & 0xff), 0x9, 0x4, 0, 0, 0, 3 });
                        try held.appendSlice(gpa, block[1..]);
                        first_len = held.items.len;
                    }
                    try head(p, "/second");
                    Play.pass(100 * second);
                    try give(p, 10);
                },
                3 => {
                    Play.pass(times * 30 * second);
                    try give(p, 1);
                },
                4 => {
                    Play.pass(times * 29 * second);
                    try give(p, 1);
                },
                5 => switch (case) {
                    // The sixtieth second.
                    .trickled, .continuation, .draining, .busy => {
                        try testing.expectEqual(null, p.goaway);
                        Play.pass(second);
                        try give(p, 1);
                        if (case == .draining) draining.store(true, .release);
                        // The handler may go once the connection is over:
                        // nothing is read after this, so nothing else lets it.
                        if (case == .busy) p.go.post(p.co.io());
                    },
                    // The rest of the first head and the beginning of the second, at once.
                    .in_time, .off => try give(p, first_len - at + 10),
                },
                6 => {
                    // Nothing is read after the GOAWAY.
                    try testing.expect(case == .in_time or case == .off);
                    Play.pass(times * 59 * second);
                    try give(p, 1);
                },
                7 => {
                    try testing.expectEqual(null, p.goaway);
                    try testing.expectEqual(@as(u16, 200), p.on(3).status);
                    try give(p, held.items.len - at);
                },
                else => {
                    try testing.expectEqual(@as(u16, 200), p.on(5).status);
                    p.done = true;
                },
            }
        }
    };
    defer T.held.deinit(gpa);
    for ([_]T.Case{ .trickled, .continuation, .in_time, .off, .draining, .busy }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        T.case = case;
        T.held.clearRetainingCapacity();
        T.at = 0;
        T.timeouts = 0;
        T.other_errors = 0;
        T.draining.store(false, .release);
        var p: Play = undefined;
        try p.run(.{ .handler = site, .on_error = T.onError, .draining = &T.draining, .limits = .{
            .head_timeout = if (case == .off) 0 else 60 * second,
        } }, 1, T.script);
        const late = case == .trickled or case == .continuation or case == .draining or case == .busy;
        // The one GOAWAY, and the last: a server that drains says no NO_ERROR after it.
        try testing.expectEqual(@as(?h2.ErrorCode, if (late) .enhance_your_calm else null), p.goaway);
        try testing.expectEqual(@as(usize, @intFromBool(late)), T.timeouts);
        try testing.expectEqual(@as(usize, 0), T.other_errors);
        // With no limit no read asks for the time.
        if (case == .off) try testing.expectEqual(@as(usize, 0), Play.clock_reads);
        // The head that was never whole reached no handler.
        if (late) try testing.expectEqual(@as(u16, 0), p.on(3).status);
    }
}

test "head_timeout: the time a preface took is not a head's, and a frame that is no header block is not under this clock" {
    const T = struct {
        var held: std.ArrayList(u8) = .empty;
        var at: usize = 0;
        var errors: usize = 0;

        fn onError(_: ?*anyopaque, _: Server.ErrorKind, _: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
            errors += 1;
        }

        fn give(p: *Play, n: usize) !void {
            try p.wire.appendSlice(gpa, held.items[at..][0..n]);
            at += n;
        }

        fn script(p: *Play) !void {
            switch (p.step) {
                0 => {
                    // What the client's engine said to the server's SETTINGS
                    // goes behind its own preface.
                    try held.appendSlice(gpa, p.start.items);
                    try held.appendSlice(gpa, p.wire.items);
                    p.wire.clearRetainingCapacity();
                    try give(p, 10);
                },
                // All but a second of the limit for the preface.
                1 => {
                    Play.pass(59 * second);
                    try give(p, held.items.len - at);
                },
                2 => {
                    _ = try p.conn.startStream(&held, &.{
                        .{ .name = ":method", .value = "GET" },
                        .{ .name = ":scheme", .value = "http" },
                        .{ .name = ":path", .value = "/a/path/long/enough/to/come/in/parts" },
                        .{ .name = ":authority", .value = "t" },
                    }, true);
                    try testing.expect(held.items.len - at > 9 + 8);
                    try give(p, 10);
                },
                // And all but a second of it for the head.
                3 => {
                    Play.pass(59 * second);
                    try give(p, 1);
                },
                4 => {
                    try testing.expectEqual(null, p.goaway);
                    try give(p, held.items.len - at);
                },
                5 => {
                    try testing.expectEqual(@as(u16, 200), p.on(1).status);
                    // A PING, a part at a time, for many times the limit.
                    try p.conn.sendPing(&held, @splat('q'));
                    try testing.expectEqual(@as(usize, 9 + 8), held.items.len - at);
                    try give(p, 5);
                },
                6, 7, 8 => {
                    Play.pass(100 * second);
                    try give(p, 1);
                },
                9 => {
                    Play.pass(100 * second);
                    try give(p, held.items.len - at);
                },
                else => {
                    try testing.expectEqual(null, p.goaway);
                    p.done = true;
                },
            }
        }
    };
    defer T.held.deinit(gpa);
    T.held.clearRetainingCapacity();
    T.at = 0;
    T.errors = 0;
    Play.hold_start = true;
    var p: Play = undefined;
    try p.run(.{ .handler = site, .on_error = T.onError, .limits = .{ .head_timeout = 60 * second } }, 1, T.script);
    try testing.expectEqual(null, p.goaway);
    try testing.expectEqual(@as(usize, 0), T.errors);
    // The script came to its end.
    try testing.expect(p.done);
}

test "head_timeout: the default is a minute" {
    try testing.expectEqual(@as(u64, 60 * second), (h2_server.Limits{}).head_timeout);
}
