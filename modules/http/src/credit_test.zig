// SPDX-License-Identifier: MIT

//! Received octets and the windows of the HTTP/2 server (RFC 9113 section 5.2):
//! that requests which wait for a handler never hold up the ones that have one,
//! what a client can make the server hold, and that every octet comes back to
//! the connection's window once.
//!
//! The client is a script that keeps to the windows. It runs where the server
//! reads, on one task with it (or with its handlers as coroutines), so a run is
//! a function of its script, and "nobody can go on" is seen, not timed. All but the
//! one with `Unread`, where a send that waits needs a thread of its own.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const testkit = @import("testkit");
const mux = @import("mux.zig");
const Server = @import("Server.zig");
const Coroutines = @import("h2_corpus_test.zig").Coroutines;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const window = h2.default_initial_window_size;
const zeros: [h2.default_max_frame_size]u8 = @splat('z');

/// One request of the client.
const Call = struct {
    path: []const u8,
    /// Octets of the body still to be sent.
    left: usize,
    /// END_STREAM with the last of them. Else the request stays open.
    ends: bool = true,
    /// RST_STREAM instead, once no more than this is left.
    reset_at: ?usize = null,
    /// Its `content-length`, if it tells one.
    length: ?usize = null,

    id: u31 = 0,
    sent: usize = 0,
    /// Nothing more goes out on the stream.
    closed: bool = false,
    /// The response is complete, or its stream was reset.
    over: bool = false,
    reset: ?h2.ErrorCode = null,
    answer: std.ArrayList(u8) = .empty,

    fn wants(c: *const Call) bool {
        return !c.closed and !c.over and (c.left != 0 or c.ends);
    }
};

const Client = struct {
    gpa: Allocator,
    conn: h2.Connection,
    calls: []Call,
    wire: std.ArrayList(u8) = .empty,
    /// Of `wire`, what the server has.
    gone: usize = 0,
    /// The script.
    act: *const fn (c: *Client) anyerror!void = takeTurn,
    events: std.ArrayList(h2.Event) = .empty,
    from_server: Writer.Allocating,
    seen: usize = 0,
    /// Whose turn it is to send. The newest call begins.
    turn: usize = 0,
    /// Null: every call is opened at once and sends whole frames in turn.
    random: ?std.Random = null,
    opened: usize = 0,
    co: ?*Coroutines = null,
    /// Calls that wait for an answer, have octets to send and may not.
    stuck: usize = 0,
    /// The least the client could have sent on the connection.
    least: i64 = std.math.maxInt(i64),
    goaway: ?h2.ErrorCode = null,
    /// How the script ended: `EndOfStream`, when it had nothing more to say.
    ended: ?anyerror = null,
    reader: Reader,

    fn init(c: *Client, gpa: Allocator, calls: []Call, buffer: []u8) !void {
        c.* = .{
            .gpa = gpa,
            // The server resets what is left when the script is over.
            .conn = .init(gpa, .client, .{ .max_reset_streams = 1000 }),
            .calls = calls,
            .from_server = .init(gpa),
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 },
        };
        try c.conn.sendPreface(&c.wire);
    }

    fn deinit(c: *Client) void {
        for (c.calls) |*call| call.answer.deinit(c.gpa);
        for (c.events.items) |*ev| ev.deinit(c.gpa);
        c.events.deinit(c.gpa);
        c.wire.deinit(c.gpa);
        c.from_server.deinit();
        c.conn.deinit();
    }

    /// The server reads: the client takes what is there, and sends one thing.
    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const c: *Client = @alignCast(@fieldParentPtr("reader", r));
        if (c.co) |co| co.settle();
        if (c.ended) |e| return if (e == error.EndOfStream) error.EndOfStream else error.ReadFailed;
        if (c.gone == c.wire.items.len) {
            c.wire.clearRetainingCapacity();
            c.gone = 0;
            c.act(c) catch |err| {
                c.ended = err;
                return error.ReadFailed;
            };
            if (c.wire.items.len == 0) {
                c.ended = error.EndOfStream;
                return error.EndOfStream;
            }
        }
        const n = try w.write(limit.sliceConst(c.wire.items[c.gone..]));
        c.gone += n;
        return n;
    }

    fn takeTurn(c: *Client) !void {
        try c.take();
        try c.say();
    }

    /// What the server has said since the last time.
    fn take(c: *Client) !void {
        const new = c.from_server.written()[c.seen..];
        c.seen += new.len;
        try c.conn.recv(new, &c.wire, &c.events);
        for (c.events.items) |*ev| {
            switch (ev.*) {
                .headers => |hd| if (hd.end_stream) {
                    c.byId(hd.stream_id).over = true;
                },
                .data => |d| {
                    const call = c.byId(d.stream_id);
                    try call.answer.appendSlice(c.gpa, d.data);
                    call.over = call.over or d.end_stream;
                },
                .stream_reset => |rst| {
                    const call = c.byId(rst.stream_id);
                    call.reset = rst.code;
                    call.over = true;
                    call.closed = true;
                },
                .goaway => |g| c.goaway = g.code,
                else => {},
            }
            ev.deinit(c.gpa);
        }
        c.events.clearRetainingCapacity();
    }

    fn say(c: *Client) !void {
        if (c.opened != 0) c.least = @min(c.least, c.conn.conn_send_window);
        while (c.opened < c.calls.len and (c.random == null or c.wire.items.len == 0)) try c.openNext();
        // What answers the server alone (acks) goes out with the rest.
        for (0..c.calls.len) |_| {
            c.turn = if (c.random) |rnd| rnd.uintLessThan(usize, c.calls.len) else if (c.turn == 0) c.calls.len - 1 else c.turn - 1;
            if (try c.sendOne(&c.calls[c.turn])) return;
        }
        for (0..c.calls.len) |i| if (try c.sendOne(&c.calls[i])) return;
        // The octets end here, and with them the connection: what waits now would for ever.
        for (c.calls) |*call| {
            c.stuck += @intFromBool(call.id != 0 and call.wants());
        }
    }

    fn openNext(c: *Client) !void {
        const call = &c.calls[c.opened];
        c.opened += 1;
        var digits: [20]u8 = undefined;
        const fields = [_]hpack.Field{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":authority", .value = "t" },
            .{ .name = ":path", .value = call.path },
            .{ .name = "content-length", .value = try std.mem.print(&digits, "{d}", .{call.length orelse 0}) },
        };
        call.id = try c.conn.startStream(&c.wire, fields[0..if (call.length == null) 4 else 5], call.left == 0 and call.ends and call.reset_at == null);
        call.closed = call.left == 0 and call.ends and call.reset_at == null;
    }

    fn sendOne(c: *Client, call: *Call) !bool {
        if (call.id == 0) return false;
        if (call.reset_at) |at| if (!call.closed and !call.over and call.left <= at) {
            try c.conn.sendRstStream(&c.wire, call.id, .cancel);
            call.closed = true;
            call.over = true;
            return true;
        };
        if (!call.wants()) return false;
        const st = c.conn.streams.getPtr(call.id) orelse return false;
        const room: usize = @intCast(@max(0, @min(c.conn.conn_send_window, st.send_window)));
        var n = @min(call.left, room, zeros.len);
        var pad: ?u8 = null;
        if (c.random) |rnd| {
            n = @min(n, rnd.uintLessThan(usize, zeros.len) + 1);
            if (rnd.uintLessThan(u32, 4) == 0 and room - n > 256 and n + 256 <= zeros.len) pad = rnd.int(u8);
        }
        if (n == 0 and call.left != 0) return false;
        const end = call.ends and n == call.left;
        if (pad) |p| {
            // What the layer has no function for: a padded frame, charged by hand.
            try h2.encodeData(c.gpa, &c.wire, call.id, zeros[0..n], .{ .pad = p });
            c.conn.conn_send_window -= @as(i64, p) + 1 + @as(i64, @intCast(n));
            st.send_window -= @as(i64, p) + 1 + @as(i64, @intCast(n));
            if (end) try c.conn.sendData(&c.wire, call.id, "", true);
        } else try c.conn.sendData(&c.wire, call.id, zeros[0..n], end);
        call.left -= n;
        call.sent += n;
        call.closed = end;
        return true;
    }

    fn byId(c: *Client, id: u31) *Call {
        return &c.calls[(id - 1) / 2];
    }
};

/// Reads its body whole, or a part of it, or nothing; answers or fails.
fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/none")) return rw.writeAll("none");
    if (std.mem.eql(u8, req.path, "/fail")) return error.Boom;
    if (std.mem.eql(u8, req.path, "/part")) {
        try req.reader().discardAll(1000);
        return rw.writeAll("part");
    }
    try rw.writer().print("{d}", .{try req.reader().discardRemaining()});
}

/// All but `/kept`, whose body the server collects.
fn streams(_: ?*anyopaque, p: mux.RequestPreview) bool {
    return !std.mem.eql(u8, p.path(), "/kept");
}

/// `handlers` 0: one after another on the connection's own task.
fn serve(gpa: Allocator, c: *Client, handlers: u32, limits: h2_server.Limits, max_body: ?u64) void {
    var opts: h2_server.Options = .{ .handler = handler, .stream_request = streams, .limits = limits, .max_body_bytes = max_body };
    if (handlers == 0) return h2_server.serve(gpa, opts, &c.reader, &c.from_server.writer);
    var co: Coroutines = undefined;
    co.init(testing.allocator);
    defer co.deinit();
    c.co = &co;
    opts.dispatcher = .{ .ctx = &co, .spawn = Coroutines.spawn, .io = co.io(), .max_concurrent_handlers = handlers };
    h2_server.serve(gpa, opts, &c.reader, &c.from_server.writer);
    co.settle();
}

test "credit: requests that wait for a handler do not hold up the ones that have one" {
    const gpa = testing.allocator;
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);
    for ([_]struct { calls: usize, least: usize, step: usize }{
        // 0 to 31 KB, far more in all than one window.
        .{ .calls = 32, .least = 0, .step = 1000 },
        // Each more than its own window lets in before a handler reads.
        .{ .calls = 32, .least = 100_000, .step = 0 },
        .{ .calls = 100, .least = 70_000, .step = 0 },
    }) |x| for ([_]u32{ 0, 1, 3, 8 }) |handlers| {
        const calls = try gpa.alloc(Call, x.calls);
        defer gpa.free(calls);
        for (calls, 0..) |*call, i| call.* = .{ .path = "/", .left = x.least + i * x.step };
        var c: Client = undefined;
        try c.init(gpa, calls, buffer);
        defer c.deinit();
        errdefer std.debug.print("{d} calls, {d} handlers: {d} calls stuck, {d} octets of window left\n", .{ x.calls, handlers, c.stuck, c.least });
        serve(gpa, &c, handlers, .{}, null);
        try testing.expectEqual(@as(?anyerror, error.EndOfStream), c.ended);
        try testing.expectEqual(@as(usize, 0), c.stuck);
        for (calls, 0..) |*call, i| {
            var want: [20]u8 = undefined;
            try testing.expectEqualStrings(try std.mem.print(&want, "{d}", .{x.least + i * x.step}), call.answer.items);
        }
        // The connection never made anybody wait.
        try testing.expect(c.least > window / 3);
    };
}

/// What the server holds at the most, and has not given back.
const Held = struct {
    inner: Allocator,
    now: usize = 0,
    most: usize = 0,

    fn allocator(h: *Held) Allocator {
        return .{ .ptr = h, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn change(h: *Held, old: usize, new: usize) void {
        h.now = h.now - old + new;
        h.most = @max(h.most, h.now);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const h: *Held = @ptrCast(@alignCast(ctx));
        const p = h.inner.rawAlloc(len, a, ra) orelse return null;
        h.change(0, len);
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const h: *Held = @ptrCast(@alignCast(ctx));
        if (!h.inner.rawResize(m, a, len, ra)) return false;
        h.change(m.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const h: *Held = @ptrCast(@alignCast(ctx));
        const p = h.inner.rawRemap(m, a, len, ra) orelse return null;
        h.change(m.len, len);
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const h: *Held = @ptrCast(@alignCast(ctx));
        h.inner.rawFree(m, a, ra);
        h.change(m.len, 0);
    }
};

test "credit: what a client that fills every stream and ends none can make the server hold" {
    const gpa = testing.allocator;
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);
    const streams_open = (h2_server.Limits{}).max_concurrent_streams;
    // Every stream, and every handler, is on one that never ends. A handler reads what there is and waits.
    const each = 200_000;
    for ([_]struct { handlers: u32, max_unread: ?usize }{
        .{ .handlers = 0, .max_unread = null },
        .{ .handlers = 8, .max_unread = null },
        .{ .handlers = 8, .max_unread = 256 * 1024 },
        .{ .handlers = 8, .max_unread = 0 },
    }) |x| {
        const calls = try gpa.alloc(Call, streams_open + 1);
        defer gpa.free(calls);
        for (calls) |*call| call.* = .{ .path = "/", .left = each, .ends = false };
        var c: Client = undefined;
        try c.init(gpa, calls, buffer);
        defer c.deinit();
        var held: Held = .{ .inner = gpa };
        serve(held.allocator(), &c, x.handlers, .{ .max_unread = x.max_unread }, null);
        try testing.expectEqual(@as(?anyerror, error.EndOfStream), c.ended);
        errdefer std.debug.print("{d} handlers, max_unread {?d}: {d} octets held\n", .{ x.handlers, x.max_unread, held.most });
        // One stream more than allowed is refused, and what came for it is not held.
        try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), calls[streams_open].reset);
        const served = @max(1, x.handlers);
        var unread: usize = 0;
        for (calls[0..streams_open], 0..) |*call, i| if (i >= served) {
            try testing.expect(call.sent <= window);
            unread += call.sent;
        };
        if (x.max_unread) |most| {
            try testing.expect(unread >= most and unread <= most + window);
        } else {
            // The running ones got all they wanted, every other a window and no more.
            for (calls[0..served]) |*call| try testing.expectEqual(@as(usize, each), call.sent);
            try testing.expectEqual((streams_open - served) * @as(usize, window), unread);
        }
        // The lists of octets grow by halves. Beside them: heads, buffers of the handlers, frames.
        const bodies = (x.max_unread orelse streams_open * @as(usize, window)) + window;
        try testing.expect(held.most <= bodies * 3 / 2 + 1024 * 1024);
        try testing.expectEqual(@as(usize, 0), held.now);
    }
}

/// Handlers on threads of their own.
const Threads = struct {
    list: [16]std.Thread = undefined,
    n: usize = 0,

    /// Called by the connection's task and by handlers that end, under one lock.
    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        if (t.n == t.list.len) return false;
        t.list[t.n] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        t.n += 1;
        return true;
    }

    fn run(task: mux.Task) void {
        task.func(task.ctx);
    }
};

test "credit: a client that fills every stream, ends none and says no more is ended by read_timeout_ms" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Seen = struct {
        sum: ?Server.ConnSummary = null,
        read_failed: std.atomic.Value(u32) = .init(0),

        fn closed(ctx: ?*anyopaque, sum: Server.ConnSummary) void {
            const t: *@This() = @ptrCast(@alignCast(ctx.?));
            t.sum = sum;
        }

        fn upload(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const t: *@This() = @ptrCast(@alignCast(req.context.?));
            return handler(req, rw) catch |err| {
                if (err == error.ReadFailed) _ = t.read_failed.fetchAdd(1, .monotonic);
                return err;
            };
        }
    };
    const open = (h2_server.Limits{}).max_concurrent_streams;
    const each = 100_000;
    for ([_]u32{ 0, 2 }) |handlers| {
        var seen: Seen = .{};
        var threads: Threads = .{};
        // Joined after the server is: what a handler that ends starts is in it then.
        defer for (threads.list[0..threads.n]) |t| t.join();
        // Everything else as it is by default.
        var server: Server = .init(io, gpa, .{
            .handler = Seen.upload,
            .context = &seen,
            .enable_h2c = true,
            .h2_stream_request = streams,
            .h2_dispatcher = if (handlers == 0) null else .{ .ctx = &threads, .spawn = Threads.spawn, .max_concurrent_handlers = handlers },
            .read_timeout_ms = 400,
            .on_conn_closed = Seen.closed,
            .on_conn_closed_ctx = &seen,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const T = struct {
            fn run(s: *Server) void {
                s.serve() catch {};
            }
        };
        const thread = try std.Thread.spawn(.{}, T.run, .{&server});
        {
            defer thread.join();
            defer server.shutdown();
            const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
                return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
            defer stream.close(io);
            var rbuf: [4096]u8 = undefined;
            var sr = stream.reader(io, &rbuf);
            var sw = stream.writer(io, &.{});

            const calls = try gpa.alloc(Call, open);
            defer gpa.free(calls);
            for (calls) |*call| call.* = .{ .path = "/", .left = each, .ends = false };
            var c: Client = undefined;
            try c.init(gpa, calls, &.{});
            defer c.deinit();
            // The running ones take all, each of the others lets a window in.
            const running = @max(1, handlers);
            const want = running * @as(usize, each) + (open - running) * @as(usize, window);
            while (true) {
                try c.takeTurn();
                try sw.interface.writeAll(c.wire.items);
                const said = c.wire.items.len;
                c.wire.clearRetainingCapacity();
                var sent: usize = 0;
                for (calls) |*call| sent += call.sent;
                if (sent == want) break;
                if (said != 0) continue;
                try sr.interface.fillMore();
                try c.from_server.writer.writeAll(sr.interface.buffered());
                sr.interface.tossBuffered();
            }
            // Not a word more. The server hangs up by itself.
            while (true) {
                sr.interface.tossBuffered();
                sr.interface.fillMore() catch break;
            }
        }
        const sum = seen.sum orelse return error.NotClosed;
        try testing.expectEqual(Server.ConnEnd.timed_out, sum.end);
        // Who had a handler was told; the others never got one.
        try testing.expectEqual(@max(1, handlers), seen.read_failed.load(.acquire));
    }
    // On at the default, so such a client holds what it filled for ten seconds.
    try testing.expectEqual(@as(u32, 10_000), (Server.Options{ .handler = handler }).read_timeout_ms);
}

test "credit: octets for a request that is answered, reset or refused come back, and none is held" {
    const gpa = testing.allocator;
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);
    const T = struct {
        var memory: *Held = undefined;
        /// The most the server had while the streams ended.
        var before: usize = undefined;

        /// One stream of each kind over, then more octets for them than ten windows hold, as
        /// they come from a client that has not heard of it yet.
        fn act(c: *Client) anyerror!void {
            const new = c.from_server.written()[c.seen..];
            c.seen += new.len;
            try c.conn.recv(new, &c.wire, &c.events);
            for (c.events.items) |*ev| {
                if (ev.* == .goaway) c.goaway = ev.goaway.code;
                ev.deinit(c.gpa);
            }
            c.events.clearRetainingCapacity();
            c.least = @min(c.least, c.conn.conn_send_window);
            if (c.opened == 0) {
                while (c.opened < c.calls.len) try c.openNext();
                return h2.encodeRstStream(c.gpa, &c.wire, 3, .cancel);
            }
            if (c.turn == 4) before = memory.most;
            if (c.turn == 40) return;
            c.turn += 1;
            for (c.calls) |*call| {
                // By hand: the client's own books say that these streams are closed.
                try h2.encodeData(c.gpa, &c.wire, call.id, zeros[0..5000], .{});
                c.conn.conn_send_window -= 5000;
            }
        }
    };
    // Answered without a look at the body, reset by the client, over the limit of streams.
    var calls = [_]Call{ .{ .path = "/none", .left = 1 }, .{ .path = "/none", .left = 1 }, .{ .path = "/none", .left = 1 } };
    var c: Client = undefined;
    try c.init(gpa, &calls, buffer);
    defer c.deinit();
    c.act = T.act;
    var held: Held = .{ .inner = gpa };
    T.memory = &held;
    serve(held.allocator(), &c, 0, .{ .max_concurrent_streams = 2 }, null);
    try testing.expectEqual(@as(?anyerror, error.EndOfStream), c.ended);
    try testing.expectEqual(@as(usize, 40), c.turn);
    try testing.expectEqual(@as(h2.ErrorCode, .no_error), c.goaway orelse .no_error);
    try testing.expect(c.least > window / 3);
    // How much a request takes is the arena's and the platform's; what came after it takes nothing.
    // Of one kind of stream alone it would be 36 times 5000.
    errdefer std.debug.print("held {d}, before {d}\n", .{ held.most, T.before });
    try testing.expect(held.most - T.before < window / 3);
}

/// A handler with something else to do than to read its body, until it is told to go.
const Busy = struct {
    co: *Coroutines,
    /// 1: go.
    gate: u32 = 0,

    fn run(req: *Server.Request, _: *Server.ResponseWriter) anyerror!void {
        const b: *Busy = @ptrCast(@alignCast(req.context.?));
        // Over the limit of the body: the read fails, and the handler goes on all the same.
        if (std.mem.eql(u8, req.path, "/capped")) try testing.expectError(error.ReadFailed, req.reader().discardAll(window));
        b.co.io().futexWaitUncancelable(u32, &b.gate, 0);
    }

    fn release(b: *Busy) void {
        b.gate = 1;
        b.co.io().futexWake(u32, &b.gate, 1);
    }
};

test "credit: with max_unread, a request given up under a handler that does not read leaves the window to the others" {
    const gpa = testing.allocator;
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);
    const Way = enum { stays, reset, malformed, broken, capped };
    const T = struct {
        var way: Way = undefined;
        var busy: *Busy = undefined;
        /// Whether the client may send again while the handler still runs.
        var open: bool = undefined;

        fn act(c: *Client) anyerror!void {
            // The connection waits for its handler before `ended` is looked at.
            errdefer busy.release();
            try c.take();
            c.turn += 1;
            const call = &c.calls[0];
            switch (c.turn) {
                1 => {
                    try c.openNext();
                    for (0..5) |_| _ = try c.sendOne(call);
                    try testing.expectEqual(@as(i64, 0), c.conn.conn_send_window);
                },
                2 => switch (way) {
                    // Something, or the client is at its end.
                    .stays, .capped => try c.conn.sendPing(&c.wire, "is it so".*),
                    .reset => try c.conn.sendRstStream(&c.wire, call.id, .cancel),
                    // Shorter than declared.
                    .malformed => try c.conn.sendData(&c.wire, call.id, "", true),
                    // An error of this stream alone, found by the layer below: a WINDOW_UPDATE of 0.
                    .broken => try c.wire.appendSlice(c.gpa, "\x00\x00\x04\x08\x00" ++ "\x00\x00\x00\x01" ++ "\x00\x00\x00\x00"),
                },
                // The clocks run after each batch of the client's.
                3...6 => {
                    try c.conn.sendPing(&c.wire, "is it so".*);
                    try testing.io.sleep(.fromMilliseconds(3), .awake);
                },
                7 => {
                    open = c.conn.conn_send_window > 0;
                    busy.release();
                    try c.conn.sendPing(&c.wire, "is it so".*);
                },
                else => {},
            }
        }
    };
    for ([_]struct { way: Way, clock: bool, open: bool }{
        // Nothing ends it, as documented for `unread_timeout` 0.
        .{ .way = .stays, .clock = false, .open = false },
        .{ .way = .stays, .clock = true, .open = true },
        // Given up: the others wait for no clock.
        .{ .way = .reset, .clock = false, .open = true },
        .{ .way = .malformed, .clock = false, .open = true },
        .{ .way = .broken, .clock = false, .open = true },
        // Its handler may still answer, so it is not given up: the clock runs.
        .{ .way = .capped, .clock = false, .open = false },
        .{ .way = .capped, .clock = true, .open = true },
    }) |x| {
        errdefer std.debug.print("{t}, clock {}: the window is open: {}\n", .{ x.way, x.clock, T.open });
        T.open = false;
        T.way = x.way;
        // The body over its limit declares no length: one that does is refused at its head,
        // and no handler runs.
        var calls = [_]Call{.{ .path = if (x.way == .capped) "/capped" else "/", .left = window + 1, .ends = false, .length = if (x.way == .capped) null else window + 1 }};
        var c: Client = undefined;
        try c.init(gpa, &calls, buffer);
        defer c.deinit();
        c.act = T.act;
        var co: Coroutines = undefined;
        co.init(gpa);
        defer co.deinit();
        c.co = &co;
        var busy: Busy = .{ .co = &co };
        T.busy = &busy;
        h2_server.serve(gpa, .{
            .handler = Busy.run,
            .context = &busy,
            .stream_request = streams,
            .max_body_bytes = if (x.way == .capped) 1000 else null,
            .limits = .{ .max_unread = 0, .unread_timeout = if (x.clock) std.time.ns_per_ms else 0 },
            .dispatcher = .{ .ctx = &co, .spawn = Coroutines.spawn, .io = co.io(), .max_concurrent_handlers = 4 },
        }, &c.reader, &c.from_server.writer);
        co.settle();
        try testing.expectEqual(@as(?anyerror, error.EndOfStream), c.ended);
        try testing.expectEqual(x.open, T.open);
    }
}

/// A connection whose client reads the server's first frames, then nothing, and
/// writes all the same.
const Unread = struct {
    const io = testing.io;
    const downloads = 12;

    m: std.Io.Mutex = .init,
    to_server: std.ArrayList(u8) = .empty,
    /// What it still reads: less than a part of an answer, so that the first send of
    /// one waits, and all other handlers stage behind it.
    room: std.atomic.Value(usize) = .init(4096),
    cut: std.atomic.Value(bool) = .init(false),
    in: Reader,
    out: Writer,
    answer: []const u8,
    /// Handlers that are at their answer.
    answering: std.atomic.Value(u32) = .init(0),
    threads: [downloads + 1]std.Thread = undefined,
    n: usize = 0,

    fn nap() void {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }

    fn put(u: *Unread, octets: []const u8) Writer.Error!void {
        const room = u.room.load(.monotonic);
        u.room.store(room -| octets.len, .release);
        if (octets.len <= room) return;
        while (!u.cut.load(.acquire)) nap();
        return error.WriteFailed;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const u: *Unread = @alignCast(@fieldParentPtr("out", w));
        for (data[0 .. data.len - 1]) |d| try u.put(d);
        for (0..splat) |_| try u.put(data[data.len - 1]);
        return Writer.countSplat(data, splat);
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const u: *Unread = @alignCast(@fieldParentPtr("in", r));
        while (true) : (nap()) {
            u.m.lockUncancelable(io);
            defer u.m.unlock(io);
            const there = limit.minInt(u.to_server.items.len);
            if (there != 0) {
                const n = try w.write(u.to_server.items[0..there]);
                u.to_server.replaceRangeAssumeCapacity(0, n, "");
                return n;
            }
            if (u.cut.load(.acquire)) return error.EndOfStream;
        }
    }

    fn say(u: *Unread, wire: *std.ArrayList(u8)) !void {
        u.m.lockUncancelable(io);
        defer u.m.unlock(io);
        try u.to_server.appendSlice(testing.allocator, wire.items);
        wire.clearRetainingCapacity();
    }

    fn spawn(ctx: ?*anyopaque, task: h2_server.Task) bool {
        const u: *Unread = @ptrCast(@alignCast(ctx.?));
        u.threads[u.n] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        u.n += 1;
        return true;
    }

    fn run(task: h2_server.Task) void {
        task.func(task.ctx);
    }

    fn large(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const u: *Unread = @ptrCast(@alignCast(req.context.?));
        // All heads are out before the first send waits: a handler stages no more
        // while its own is on the way.
        try rw.writeAll("b");
        try rw.flush();
        _ = u.answering.fetchAdd(1, .release);
        while (u.answering.load(.acquire) < downloads and !u.cut.load(.acquire)) nap();
        try rw.writeAll(u.answer);
    }

    fn serve(u: *Unread) void {
        h2_server.serveStream(std.heap.smp_allocator, &u.in, &u.out, null, .{ // global-alloc-ok: a test's server, used from several threads
            .handler = large,
            .context = u,
            .dispatcher = .{ .ctx = u, .spawn = spawn, .max_concurrent_handlers = 32 },
        });
    }

    fn until(u: *Unread, comptime done: fn (*Unread) bool) !void {
        const began = std.Io.Clock.awake.now(io);
        while (!done(u)) : (nap()) {
            if (began.durationTo(std.Io.Clock.awake.now(io)).toSeconds() >= 10) return error.Stuck;
        }
    }

    fn stuck(u: *Unread) bool {
        return u.room.load(.acquire) == 0 and u.answering.load(.acquire) == downloads;
    }

    fn heard(u: *Unread) bool {
        u.m.lockUncancelable(io);
        defer u.m.unlock(io);
        return u.to_server.items.len == 0;
    }
};

test "credit: a client that reads nothing of many large answers is still read" {
    const gpa = testing.allocator;
    const answer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(answer);
    @memset(answer, 'b');
    var buffer: [4096]u8 = undefined;
    var u: Unread = .{
        .in = .{ .vtable = &.{ .stream = Unread.stream }, .buffer = &buffer, .seek = 0, .end = 0 },
        .out = .{ .vtable = &.{ .drain = Unread.drain }, .buffer = &.{} },
        .answer = answer,
    };
    defer u.to_server.deinit(gpa);
    var conn: h2.Connection = .init(gpa, .client, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try conn.sendPreface(&wire);
    try conn.sendWindowUpdate(&wire, 0, 1 << 30);
    const get = [_]hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "t" }, .{ .name = ":path", .value = "/" } };
    for (0..Unread.downloads) |_| _ = try conn.startStream(&wire, &get, true);
    try u.say(&wire);

    const serving = try std.Thread.spawn(.{}, Unread.serve, .{&u});
    defer {
        u.cut.store(true, .release);
        serving.join();
        for (u.threads[0..u.n]) |t| t.join();
    }
    // One send waits for the client, and behind it the other handlers stage what
    // they may. Too short a while hides a defect, and fails nothing.
    try u.until(Unread.stuck);
    for (0..50) |_| Unread.nap();
    const post = [_]hpack.Field{ .{ .name = ":method", .value = "POST" }, get[1], get[2], get[3] };
    const up = try conn.startStream(&wire, &post, false);
    const part: [60_000]u8 = @splat('u');
    try conn.sendData(&wire, up, &part, true);
    try u.say(&wire);
    try u.until(Unread.heard);
}

test "credit: random requests: the window of the connection comes back once for every octet and is never shut" {
    const gpa = testing.allocator;
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);
    var sent: usize = 0;
    for (0..60) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const rnd = prng.random();
        var calls: [40]Call = undefined;
        const paths = [_][]const u8{ "/", "/", "/part", "/none", "/fail", "/kept" };
        for (&calls) |*call| {
            call.* = .{ .path = paths[rnd.uintLessThan(usize, paths.len)], .left = if (rnd.boolean()) rnd.uintLessThan(usize, 3000) else rnd.uintLessThan(usize, 150_000) };
            switch (rnd.uintLessThan(u32, 6)) {
                0 => call.reset_at = rnd.uintLessThan(usize, call.left + 1),
                1 => call.ends = false,
                else => {},
            }
        }
        // `/kept`: two of these are more than all of them may have.
        const max_body: ?u64 = if (seed % 3 == 0) 40_000 else null;
        const handlers: u32 = @intCast(seed % 4);
        const limits: h2_server.Limits = .{ .max_concurrent_streams = if (seed % 5 == 0) 12 else 100 };
        var c: Client = undefined;
        try c.init(gpa, &calls, buffer);
        defer c.deinit();
        c.random = rnd;
        errdefer std.debug.print("seed {d}: {?t}, {d} octets of window at the least, {d} calls stuck\n", .{ seed, c.goaway, c.least, c.stuck });
        // In test builds the server itself counts after every read (`checkCredit`).
        serve(gpa, &c, handlers, limits, max_body);
        // Bodies past the limit end the connection, maybe before the script is over.
        try c.take();
        if (c.goaway != null) try testing.expect(max_body != null and c.goaway.? == .no_error);
        if (c.goaway == null) try testing.expectEqual(@as(?anyerror, error.EndOfStream), c.ended);
        try testing.expect(c.least > window / 4);
        try testing.expect(c.conn.conn_send_window <= window);
        for (&calls) |*call| sent += call.sent;
        if (c.goaway != null or max_body != null) continue;
        // Every request that ends has its answer, though some never end and one handler may
        // wait for such a one: those behind it go when the client is done.
        for (&calls) |*call| if (handlers > 2 and call.ends and call.reset_at == null and call.reset == null and std.mem.eql(u8, call.path, "/none"))
            try testing.expectEqualStrings("none", call.answer.items);
    }
    // Many windows' worth, else a leak would not show.
    try testing.expect(sent > 500 * @as(usize, window));
}
