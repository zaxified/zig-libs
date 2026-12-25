// SPDX-License-Identifier: MIT
//! A client that sends a request and reads nothing must not keep the lock of
//! the shared `mcp.Server`: every path that writes to a peer, over HTTP/1.1
//! (an answer larger than what the sockets take) and over HTTP/2 (a stream
//! window of zero), with a second client that must be answered meanwhile.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const mcp = @import("mcp");
const router = @import("router");
const root = @import("root.zig");

const meta = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"c\",\"version\":\"1\"},\"io.modelcontextprotocol/clientCapabilities\":{}}";
/// Over HTTP/1.1 more than a loopback connection takes on its own; over HTTP/2
/// the window is zero, and this is more than the transport queues.
const big_h1 = 16 * 1024 * 1024;
const big_h2 = 1024 * 1024;

/// The server's lock, which counts.
const CountedLock = struct {
    m: std.Io.Mutex = .init,
    taken: std.atomic.Value(u32) = .init(0),

    fn lock(ctx: ?*anyopaque) void {
        const self: *CountedLock = @ptrCast(@alignCast(ctx.?));
        self.m.lockUncancelable(testing.io);
        _ = self.taken.fetchAdd(1, .release);
    }
    fn unlock(ctx: ?*anyopaque) void {
        const self: *CountedLock = @ptrCast(@alignCast(ctx.?));
        self.m.unlock(testing.io);
    }
    fn iface(self: *CountedLock) root.Lock {
        return .{ .ctx = self, .lockFn = lock, .unlockFn = unlock };
    }
};

/// Runs each HTTP/2 stream on a thread of its own.
const Threads = struct {
    threads: [4]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    fn spawn(ctx: ?*anyopaque, task: http.Server.H2Task) bool {
        const d: *Threads = @ptrCast(@alignCast(ctx.?));
        const i = d.n.load(.monotonic);
        if (i == d.threads.len) return false;
        d.threads[i] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        d.n.store(i + 1, .release);
        return true;
    }
    fn run(task: http.Server.H2Task) void {
        task.func(task.ctx);
    }
};

/// Everything `mcp-http` can hold open or stream, on a server with a lock.
const Rig = struct {
    server: mcp.Server,
    events: mcp.events.Events,
    listens: root.Listens,
    lock: CountedLock = .{},
    transport: root.Transport,
    router: router.Router,
    threaded: std.Io.Threaded,
    threads: Threads = .{},
    http: http.Server,
    thread: std.Thread,
    big: usize,
    tools_run: std.atomic.Value(u32) = .init(0),
    tools_done: std.atomic.Value(u32) = .init(0),

    const Mode = enum {
        h1,
        /// Each stream on a thread.
        h2,
        /// No dispatcher: the connection's own thread runs the handlers.
        h2_alone,
    };

    fn start(r: *Rig, mode: Mode) !void {
        const gpa = testing.allocator;
        const h2 = mode != .h1;
        r.big = if (h2) big_h2 else big_h1;
        r.lock = .{};
        r.threads = .{};
        r.tools_run = .init(0);
        r.tools_done = .init(0);
        r.server = .init(gpa, .{ .name = "t", .version = "1" });
        errdefer r.server.deinit();
        r.server.push = true;
        const any = "{\"type\":\"object\"}";
        try r.server.addTool(.{ .name = "quick", .description = "d", .input_schema = any, .handler = quick });
        try r.server.addTool(.{ .name = "large", .description = "d", .input_schema = any, .handler = large, .ctx = r });
        try r.server.addTool(.{ .name = "talks", .description = "d", .input_schema = any, .handler = talks, .ctx = r });
        r.events = try .init(gpa, testing.io, .{ .default_poll_events = 1000 });
        errdefer r.events.deinit();
        try r.events.addType(.{ .name = "fed", .description = "d" });
        try r.events.addType(.{ .name = "checked", .description = "d", .check = check });
        try r.events.attach(&r.server);
        r.listens = .init(gpa);
        errdefer r.listens.deinit();
        r.transport = .{ .gpa = gpa, .server = &r.server, .listens = &r.listens, .lock = r.lock.iface() };
        r.router = .init(gpa);
        errdefer r.router.deinit();
        try r.router.use(r.transport.middleware());
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        r.http = .init(r.io(), gpa, .{
            .handler = r.router.handler(),
            .context = &r.router,
            // Longer than any wait here: a held lock is not let go by it.
            .write_timeout_ms = 120_000,
            .enable_h2c = h2,
            .h2_dispatcher = if (mode == .h2) .{ .ctx = &r.threads, .spawn = Threads.spawn, .stall_timeout_ms = 120_000 } else null,
        });
        errdefer r.http.deinit();
        r.http.bind() catch return error.SkipZigTest;
        r.thread = try std.Thread.spawn(.{}, serve, .{&r.http});
    }

    fn stop(r: *Rig) void {
        r.http.close();
        r.http.shutdown();
        r.thread.join();
        for (r.threads.threads[0..r.threads.n.load(.acquire)]) |t| t.join();
        r.http.deinit();
        r.threaded.deinit();
        r.router.deinit();
        r.listens.deinit();
        r.events.deinit();
        r.server.deinit();
    }

    fn io(r: *Rig) std.Io {
        return r.threaded.io();
    }

    fn serve(s: *http.Server) void {
        s.serve() catch {};
    }

    fn quick(_: ?*anyopaque, call: *mcp.ToolCall) bool {
        call.write("quick answer");
        return false;
    }

    fn large(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        _ = r.tools_run.fetchAdd(1, .release);
        const text = call.arena.alloc(u8, r.big) catch return call.fail("memory");
        @memset(text, 'x');
        call.write(text);
        _ = r.tools_done.fetchAdd(1, .release);
        return false;
    }

    /// Progress past what the sockets and the transport's own queue take.
    fn talks(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        _ = r.tools_run.fetchAdd(1, .release);
        const text: [900]u8 = @splat('p'); // a line of 1 KiB is the longest there is
        for (0..r.big / text.len) |i| call.reportProgress(i, r.big / text.len, &text);
        call.write("talked");
        _ = r.tools_done.fetchAdd(1, .release);
        return false;
    }

    fn check(_: ?*anyopaque, c: *mcp.events.Check) bool {
        c.next = "end";
        if (c.cursor == null or std.mem.eql(u8, c.cursor.?, "end")) return true;
        const data = c.arena.alloc(u8, 30_000) catch return false;
        @memset(data, 'e');
        data[0..6].* = "{\"d\":\"".*;
        data[data.len - 2 ..][0..2].* = "\"}".*;
        for (0..@min(c.max_events, 1000)) |i| {
            c.add(.{ .id = c.arena.print("{d}", .{i}) catch return false, .data = data }) catch return false;
        }
        return true;
    }
};

const Request = struct {
    name: []const u8,
    method: []const u8,
    mcp_name: []const u8 = "",
    modern: bool = true,
    params: []const u8,
    /// The lock is taken this often until the request has done its work, or
    /// (tools) the tool has begun.
    locks: u32 = 0,
    /// HTTP/1.1 can only be stuck by an answer of megabytes.
    h1: bool = true,
    keepalive: bool = false,
};

const requests = [_]Request{
    .{ .name = "a tool's large result", .method = "tools/call", .mcp_name = "large", .params = "\"name\":\"large\",\"arguments\":{}" },
    .{ .name = "a tool's large result, session era", .method = "tools/call", .modern = false, .params = "\"name\":\"large\",\"arguments\":{}" },
    .{ .name = "a tool's progress", .method = "tools/call", .mcp_name = "talks", .params = "\"name\":\"talks\",\"arguments\":{},\"_meta\":{\"progressToken\":1," },
    .{ .name = "a tool's progress, session era", .method = "tools/call", .modern = false, .params = "\"name\":\"talks\",\"arguments\":{},\"_meta\":{\"progressToken\":1}" },
    .{ .name = "a tool's progress beside comments", .method = "tools/call", .mcp_name = "talks", .params = "\"name\":\"talks\",\"arguments\":{},\"_meta\":{\"progressToken\":1,", .keepalive = true },
    .{ .name = "a listen", .method = "subscriptions/listen", .params = "\"notifications\":{\"toolsListChanged\":true}", .locks = 2, .h1 = false },
    .{ .name = "an event stream", .method = "events/stream", .mcp_name = "fed", .params = "\"name\":\"fed\"", .locks = 3, .h1 = false },
    .{ .name = "an event stream's replay", .method = "events/stream", .mcp_name = "checked", .params = "\"name\":\"checked\",\"cursor\":\"0\"", .locks = 3 },
};

fn bodyOf(gpa: std.mem.Allocator, q: Request) ![]u8 {
    const own_meta = std.mem.endsWith(u8, q.params, ",");
    return gpa.print("{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"{s}\",\"params\":{{{s}{s}}}}}", .{
        q.method,
        q.params,
        if (!q.modern) "" else if (own_meta) meta["\"_meta\":{".len..] else "," ++ meta,
    });
}

/// The second client: a whole exchange on a connection of its own.
const Other = struct {
    rig: *Rig,
    answered: std.atomic.Value(bool) = .init(false),

    fn run(o: *Other) void {
        const io = o.rig.io();
        const stream = o.rig.http.boundAddress().connect(io, .{ .mode = .stream }) catch return;
        defer stream.close(io);
        const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"quick\",\"arguments\":{}}}";
        var wbuf: [512]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        sw.interface.print("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }) catch return;
        sw.interface.flush() catch return;
        var rbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        _ = sr.interface.streamRemaining(&out.writer) catch {};
        o.answered.store(std.mem.find(u8, out.written(), "quick answer") != null, .release);
    }
};

fn sleepMs(ms: u32) void {
    const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
    d.sleep(testing.io) catch {};
}

fn until(ctx: anytype, comptime ready: fn (@TypeOf(ctx)) bool) !void {
    for (0..2000) |_| {
        if (ready(ctx)) return;
        sleepMs(2);
    }
    return error.ConditionNeverHeld;
}

const Began = struct {
    rig: *Rig,
    locks: u32,

    fn ready(b: Began) bool {
        if (b.locks == 0) return b.rig.tools_run.load(.acquire) != 0;
        return b.rig.lock.taken.load(.acquire) >= b.locks;
    }
};

fn answered(o: *Other) bool {
    return o.answered.load(.acquire);
}

/// `q` is on the server and nobody reads what it gets: another client's call
/// is answered all the same.
fn othersAreServed(rig: *Rig, q: Request) !void {
    try until(Began{ .rig = rig, .locks = q.locks }, Began.ready);
    var other: Other = .{ .rig = rig };
    var task = try rig.io().concurrent(Other.run, .{&other});
    const served = until(&other, answered);
    // Ends the stuck client's connection first: `other` waits for it.
    if (std.meta.isError(served)) {
        std.debug.print("lock held by: {s}\n", .{q.name});
        rig.http.close();
        rig.http.shutdown();
    }
    task.await(rig.io());
    try served;
}

test "HTTP/1.1: a client that does not read what it asked for holds up nobody" {
    var failed: usize = 0;
    for (requests) |q| {
        if (!q.h1) continue;
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        try rig.start(.h1);
        defer rig.stop();
        const io = rig.io();
        if (q.keepalive) rig.transport.post_keepalive = .{ .io = io, .interval_ms = 1 };
        const body = try bodyOf(testing.allocator, q);
        defer testing.allocator.free(body);
        const stream = try rig.http.boundAddress().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wbuf: [512]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\n");
        if (q.modern) try sw.interface.print("MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {s}\r\n", .{q.method});
        if (q.mcp_name.len != 0) try sw.interface.print("Mcp-Name: {s}\r\n", .{q.mcp_name});
        try sw.interface.print("Content-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
        try sw.interface.flush();
        othersAreServed(rig, q) catch {
            failed += 1;
            continue;
        };
        if (!std.mem.eql(u8, q.method, "tools/call")) continue;
        // Now it reads: the answer is whole, and the last thing it gets.
        var rbuf: [64 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var got: std.Io.Writer.Allocating = .init(testing.allocator);
        defer got.deinit();
        _ = try sr.interface.streamRemaining(&got.writer);
        const text = got.written();
        const at = std.mem.findLast(u8, text, "\"id\":7") orelse return error.NoAnswer;
        try testing.expect(std.mem.findPos(u8, text, at, "notifications/progress") == null);
        if (std.mem.find(u8, q.params, "large") != null)
            try testing.expect(std.mem.count(u8, text, "x") >= big_h1)
        else
            try testing.expect(std.mem.findPos(u8, text, at, "talked") != null);
    }
    try testing.expectEqual(0, failed);
}

test "HTTP/2: a client that gives a stream no window holds up nobody" {
    var failed: usize = 0;
    for ([_]Rig.Mode{ .h2, .h2_alone }) |mode| for (requests) |q| {
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        try rig.start(mode);
        defer rig.stop();
        const io = rig.io();
        if (q.keepalive) rig.transport.post_keepalive = .{ .io = io, .interval_ms = 1 };
        const body = try bodyOf(testing.allocator, q);
        defer testing.allocator.free(body);
        const stream = try rig.http.boundAddress().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var session = try http.h2_client.Session.init(testing.allocator, &sr.interface, &sw.interface, .{ .settings = .{ .enable_push = false, .initial_window_size = 0 } });
        defer session.deinit();
        const modern = [_]http.Header{
            .{ .name = "accept", .value = "application/json, text/event-stream" },
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "mcp-protocol-version", .value = "2026-07-28" },
            .{ .name = "mcp-method", .value = q.method },
            .{ .name = "mcp-name", .value = q.mcp_name },
        };
        const n: usize = if (!q.modern) 2 else if (q.mcp_name.len == 0) 4 else 5;
        _ = try session.request(.post, "/mcp", .{ .authority = "127.0.0.1", .body = body, .headers = modern[0..n] });
        othersAreServed(rig, q) catch {
            failed += 1;
        };
    };
    try testing.expectEqual(0, failed);
}

/// Whether the client of `waits` has read what the tool reported.
var progress_read: std.atomic.Value(bool) = .init(false);

fn waits(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    call.reportProgress(1, 2, "are you there");
    for (0..2000) |_| {
        if (progress_read.load(.acquire)) break;
        sleepMs(2);
    }
    call.write(if (progress_read.load(.acquire)) "read" else "not read");
    return false;
}

test "a tool's progress reaches the client while the tool runs, over HTTP/1.1 and HTTP/2, with a dispatcher and without" {
    const q: Request = .{ .name = "", .method = "tools/call", .mcp_name = "waits", .params = "\"name\":\"waits\",\"arguments\":{},\"_meta\":{\"progressToken\":1," };
    const body = try bodyOf(testing.allocator, q);
    defer testing.allocator.free(body);
    for ([_]Rig.Mode{ .h1, .h2, .h2_alone }) |mode| {
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        try rig.start(mode);
        defer rig.stop();
        try rig.server.addTool(.{ .name = "waits", .description = "d", .input_schema = "{\"type\":\"object\"}", .handler = waits });
        progress_read.store(false, .release);
        const io = rig.io();
        const stream = try rig.http.boundAddress().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var got: [4096]u8 = undefined;
        var len: usize = 0;
        if (mode != .h1) {
            var session = try http.h2_client.Session.init(testing.allocator, &sr.interface, &sw.interface, .{});
            defer session.deinit();
            const sid = try session.request(.post, "/mcp", .{ .authority = "127.0.0.1", .body = body, .headers = &.{
                .{ .name = "accept", .value = "application/json, text/event-stream" },
                .{ .name = "content-type", .value = "application/json" },
                .{ .name = "mcp-protocol-version", .value = "2026-07-28" },
                .{ .name = "mcp-method", .value = "tools/call" },
                .{ .name = "mcp-name", .value = "waits" },
            } });
            _ = try session.awaitHead(sid);
            while (true) {
                const n = try session.readBody(sid, got[len..]);
                if (n == 0) break;
                len += n;
                if (std.mem.find(u8, got[0..len], "are you there") != null) progress_read.store(true, .release);
            }
        } else {
            try sw.interface.print("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: waits\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
            try sw.interface.flush();
            while (true) {
                var part: std.Io.Writer = .fixed(got[len..]);
                len += sr.interface.stream(&part, .unlimited) catch |e| switch (e) {
                    error.EndOfStream => break,
                    else => return e,
                };
                if (std.mem.find(u8, got[0..len], "are you there") != null) progress_read.store(true, .release);
            }
        }
        try testing.expect(std.mem.find(u8, got[0..len], "\"text\":\"read\"") != null);
    }
}
