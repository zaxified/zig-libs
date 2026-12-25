// SPDX-License-Identifier: MIT

//! Test only: requests and the answers they get, for every protocol served
//! through `mux.zig`. The HTTP/2 server and the model of `mux_test.zig` run
//! them; a protocol module runs them over its own connection and compares with
//! `overH2`. `http.mux_scenarios` is there in test builds only. An answer is
//! written down without its framing, so one text holds for all of them, with
//! `want_h3` where HTTP/3 has to differ.

const std = @import("std");
const testing = std.testing;
const mux = @import("mux.zig");
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const Server = @import("Server.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const F = hpack.Field;

/// What a handler and the hooks of one run leave for the test.
pub const Probe = struct {
    /// A handler got where it waits for the peer.
    entered: std.atomic.Value(u32) = .init(0),
    /// `on_error` calls, and the last status it named.
    errors: std.atomic.Value(u32) = .init(0),
    status: std.atomic.Value(u16) = .init(0),
    /// How a wait of the handler ended.
    failed: std.atomic.Value(bool) = .init(false),
    /// The test lets a handler go on.
    go: std.atomic.Value(u32) = .init(0),
    /// The response a handler left open. Whoever may push to it ends it.
    left_open: std.atomic.Value(u64) = .init(0),
    /// Set by the test of the hooks: the gate they must be able to take.
    gate: ?*mux.Gate = null,

    pub fn of(req: *const Server.Request) *Probe {
        return @ptrCast(@alignCast(req.context.?));
    }

    pub fn onError(ctx: ?*anyopaque, _: Server.ErrorKind, _: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        p.takeGate();
        _ = p.errors.fetchAdd(1, .monotonic);
        p.status.store(status, .monotonic);
    }

    pub fn onConnState(ctx: ?*anyopaque, _: ?std.Io.net.IpAddress, _: Server.ConnState) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        p.takeGate();
    }

    /// `on_detached_idle` over HTTP/2.
    fn onIdle(ctx: ?*anyopaque, d: mux.Detached) mux.IdleVerdict {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        d.close(@intCast(p.left_open.load(.monotonic)));
        return .proceed;
    }

    /// Hangs if the caller holds it already.
    pub fn takeGate(p: *Probe) void {
        const g = p.gate orelse return;
        g.lock();
        g.unlock();
    }
};

pub const Scenario = struct {
    name: []const u8,
    fields: []const F,
    body: []const []const u8 = &.{},
    trailers: []const F = &.{},
    /// The request never ends.
    open: bool = false,
    handler: Server.Handler,
    set: *const fn (*mux.Options) void = nothing,
    /// The answer as `Answer.text` writes it.
    want: []const u8,
    /// Where HTTP/3 has to differ, and the reason beside it.
    want_h3: ?[]const u8 = null,

    fn nothing(_: *mux.Options) void {}
};

/// What a peer has of the answer, without how it was framed.
pub const Answer = struct {
    head: []const F = &.{},
    body: []const u8 = "",
    trailers: []const F = &.{},
    end: bool = false,
    reset: ?[]const u8 = null,
    stop: bool = false,

    pub fn text(a: Answer, arena: Allocator) ![]const u8 {
        var w: Writer.Allocating = .init(arena);
        for (a.head, 0..) |f, i| try w.writer.print("{s}{s}={s}", .{ if (i == 0) "" else " ", f.name, f.value });
        if (a.body.len > 40) {
            try w.writer.print(" | {d} octets {x}", .{ a.body.len, std.hash.Crc32.hash(a.body) });
        } else if (a.body.len != 0) try w.writer.print(" | {s}", .{a.body});
        for (a.trailers) |f| try w.writer.print(" | {s}={s}", .{ f.name, f.value });
        if (a.end) try w.writer.writeAll(" | end");
        if (a.reset) |r| try w.writer.print(" | reset {s}", .{r});
        if (a.stop) try w.writer.writeAll(" | stop");
        return std.mem.trimStart(u8, w.written(), " |");
    }
};

pub fn options(sc: Scenario, probe: *Probe) mux.Options {
    var o: mux.Options = .{
        .handler = sc.handler,
        .context = probe,
        .on_error = Probe.onError,
        .on_error_ctx = probe,
        .on_conn_state = Probe.onConnState,
        .on_conn_state_ctx = probe,
    };
    sc.set(&o);
    return o;
}

pub fn get(comptime path: []const u8, comptime more: []const F) []const F {
    return head("GET", path, more);
}

pub fn head(comptime method: []const u8, comptime path: []const u8, comptime more: []const F) []const F {
    return comptime &[_]F{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "a.example" },
        .{ .name = ":path", .value = path },
    } ++ more;
}

pub const handlers = struct {
    pub fn hello(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        Probe.of(req).takeGate();
        try rw.setHeader("X-Name", "v");
        try rw.writeAll("hello");
    }

    /// What the handler got of the request line.
    pub fn target(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writer().print("{s} {s} {s}", .{ req.path, req.query, req.header("host") orelse "-" });
    }

    /// The octets of a request, as they come.
    pub fn echo(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.declareTrailers(&.{"x-end"});
        _ = try req.reader().streamRemaining(rw.writer());
        try rw.setTrailer("x-end", req.trailer("x-sum") orelse "none");
    }

    pub fn long(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        var line: [100]u8 = undefined;
        for (0..100) |i| {
            @memset(&line, 'a' + @as(u8, @intCast(i % 26)));
            try rw.writeAll(&line);
        }
    }

    pub fn noContent(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(204);
    }

    pub fn notModified(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(304);
        try rw.setHeader("ETag", "\"1\"");
    }

    pub fn failsEarly(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("never seen");
        return error.Broken;
    }

    pub fn failsLate(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("part");
        try rw.flush();
        return error.Broken;
    }

    /// Answers without reading.
    pub fn ignores(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("enough");
    }

    pub fn leavesOpen(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("early");
        try rw.flush();
        Probe.of(req).left_open.store(req.stream_id.?, .monotonic);
        rw.detach();
    }

    pub fn tunnel(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.commitHead();
        _ = try req.reader().streamRemaining(rw.writer());
    }

    /// Sets an interim status by hand and goes on as if it had worked.
    pub fn interim(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(101);
        rw.commitHead() catch {};
        rw.setStatus(200);
        rw.writeAll("fine") catch {};
    }

    /// Values with the white space a field may have around them.
    pub fn padded(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.setHeader("X-One", " \ta b\t ");
        try rw.addHeader("X-Two", "\t");
        try rw.addSetCookie(" c=1 ");
        try rw.setHeaderStatic("X-Three", " s");
        try rw.setHeaderBorrowed("X-Four", try .init("l "));
        try rw.declareTrailers(&.{"x-end"});
        try rw.writeAll("body");
        try rw.setTrailer("x-end", " 3\t");
    }

    pub fn unreachable_(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("no request like this may get here");
    }
};

pub const set = struct {
    pub fn streaming(o: *mux.Options) void {
        o.stream_request = struct {
            fn all(_: ?*anyopaque, _: mux.RequestPreview) bool {
                return true;
            }
        }.all;
    }
    pub fn small(o: *mux.Options) void {
        o.max_body_bytes = 8;
    }
    pub fn smallStreaming(o: *mux.Options) void {
        streaming(o);
        small(o);
    }
    pub fn gunzip(o: *mux.Options) void {
        o.max_decompressed_request_bytes = 1000;
    }
    pub fn altSvc(o: *mux.Options) void {
        o.alt_svc = "h3=\":443\"";
        o.server_name = "s";
    }
    pub fn padded(o: *mux.Options) void {
        o.alt_svc = "\th3=\":443\" ";
        o.server_name = " s\t";
    }
    pub fn connect(o: *mux.Options) void {
        o.allow_connect = true;
    }
};

/// "hello" as a gzip member with one stored block.
const hello_gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" ++ "\x01\x05\x00\xfa\xffhello" ++
    "\x86\xa6\x10\x36\x05\x00\x00\x00";

pub const scenarios = [_]Scenario{
    .{ .name = "a small GET", .fields = get("/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | hello | end" },
    .{ .name = "path, query and host", .fields = get("/a/../b?x=1", &.{}), .handler = handlers.target, .want = ":status=200 content-length=16 | /b x=1 a.example | end" },
    .{ .name = "HEAD has the head only", .fields = head("HEAD", "/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | end" },
    .{ .name = "204", .fields = get("/", &.{}), .handler = handlers.noContent, .want = ":status=204 | end" },
    .{ .name = "304", .fields = get("/", &.{}), .handler = handlers.notModified, .want = ":status=304 etag=\"1\" | end" },
    .{ .name = "a response in many pieces", .fields = get("/", &.{}), .handler = handlers.long, .want = ":status=200 | 10000 octets 1634b90d | end" },
    .{ .name = "a body, its trailers, and trailers back", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "the same while it arrives", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .set = set.streaming, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "malformed: a pseudo-header in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{ .{ .name = "x-sum", .value = "3" }, .{ .name = ":path", .value = "/x" } }, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a line break in a trailer", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "x-sum", .value = "3\r\nx: 4" }}, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a connection header in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "keep-alive", .value = "1" }}, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: te in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "te", .value = "trailers" }}, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "a gzip body", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "gzip" }}), .body = &.{hello_gzip}, .handler = handlers.echo, .set = set.gunzip, .want = ":status=200 trailer=x-end | hello | x-end=none | end" },
    .{ .name = "an encoding nobody decodes", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "br" }}), .body = &.{"x"}, .handler = handlers.unreachable_, .want = ":status=415 content-type=text/plain content-length=23 | Unsupported Media Type\n | end" },
    .{ .name = "white space around values", .fields = get("/", &.{}), .handler = handlers.padded, .want = ":status=200 x-one=a b x-two= set-cookie=c=1 x-three=s x-four=l trailer=x-end | body | x-end=3 | end" },
    .{ .name = "alt-svc and server", .fields = get("/", &.{}), .handler = handlers.noContent, .set = set.altSvc, .want = ":status=204 server=s alt-svc=h3=\":443\" | end" },
    .{ .name = "the same with white space around them", .fields = get("/", &.{}), .handler = handlers.noContent, .set = set.padded, .want = ":status=204 server=s alt-svc=h3=\":443\" | end" },
    .{ .name = "the server's own answers carry them too", .fields = get("/%00", &.{}), .handler = handlers.unreachable_, .set = set.altSvc, .want = ":status=400 server=s alt-svc=h3=\":443\" content-type=text/plain content-length=12 | Bad Request\n | end" },
    .{ .name = "an error before the head", .fields = get("/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "HEAD, a request the server refuses", .fields = head("HEAD", "/%00", &.{}), .handler = handlers.unreachable_, .want = ":status=400 content-type=text/plain content-length=12 | end" },
    .{ .name = "HEAD, an error before the head", .fields = head("HEAD", "/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | end" },
    .{ .name = "HEAD, a body over the cap", .fields = head("HEAD", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | end | stop" },
    .{ .name = "a 1xx status set by the handler", .fields = get("/", &.{}), .handler = handlers.interim, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "an error after it", .fields = get("/", &.{}), .handler = handlers.failsLate, .want = ":status=200 | part | reset internal", .want_h3 = ":status=200 | reset internal" }, // a reset may overtake octets taken before it
    .{ .name = "a body over the cap", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop" }, // HTTP/2 ends the connection instead
    .{ .name = "a body over the cap, more of it to come", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .open = true, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop" },
    .{ .name = "an answer before the request ended", .fields = head("POST", "/", &.{}), .body = &.{"some"}, .open = true, .handler = handlers.ignores, .set = set.streaming, .want = ":status=200 content-length=6 | enough | end | stop" },
    .{ .name = "a response left open", .fields = get("/", &.{}), .handler = handlers.leavesOpen, .want = ":status=200 | early | end" },
    .{ .name = "a response left open before the request ended", .fields = head("POST", "/", &.{}), .body = &.{"some"}, .open = true, .handler = handlers.leavesOpen, .set = set.streaming, .want = ":status=200 | early | end | stop" },
    .{ .name = "a tunnel", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .body = &.{ "ping ", "pong" }, .handler = handlers.tunnel, .set = set.connect, .want = ":status=200 | ping pong | end" },
    .{ .name = "a tunnel nobody allowed", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .handler = handlers.unreachable_, .want = ":status=501 content-type=text/plain content-length=16 | Not Implemented\n | end" },
    .{ .name = "malformed: no path", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a" } }, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a pseudo-header twice", .fields = get("/", &.{.{ .name = ":path", .value = "/" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a connection header", .fields = get("/", &.{.{ .name = "connection", .value = "close" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: upper case", .fields = get("/", &.{.{ .name = "X-Up", .value = "1" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a line break in a value", .fields = get("/", &.{.{ .name = "x", .value = "1\r\nevil: 2" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: host is not the authority", .fields = get("/", &.{.{ .name = "host", .value = "other" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: content-length is not the body", .fields = head("POST", "/", &.{.{ .name = "content-length", .value = "3" }}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "no authority at all", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" } }, .handler = handlers.target, .want = ":status=200 content-length=4 | /  - | end", .want_h3 = "reset malformed" }, // RFC 9114 §4.3.1 asks for one
};

// ── the HTTP/2 server ───────────────────────────────────────────────────────

/// The client half of an HTTP/2 connection over octets in memory.
pub const Peer = struct {
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,

    pub fn init(settings: h2.Settings) Peer {
        return .{ .conn = .init(testing.allocator, .client, .{ .settings = settings }) };
    }

    pub fn deinit(p: *Peer) void {
        for (p.events.items) |*ev| switch (ev.*) {
            .headers => |*hd| hd.headers.deinit(testing.allocator),
            else => {},
        };
        p.events.deinit(testing.allocator);
        p.wire.deinit(testing.allocator);
        p.conn.deinit();
    }

    /// What the server sent on `id`. The slices live as long as the peer.
    pub fn answer(p: *Peer, arena: Allocator, id: u31, sent: []const u8) !Answer {
        p.wire.clearRetainingCapacity();
        try p.conn.recv(sent, &p.wire, &p.events);
        var a: Answer = .{};
        var body: std.ArrayList(u8) = .empty;
        for (p.events.items) |ev| switch (ev) {
            .headers => |hd| if (hd.stream_id == id) {
                (if (a.head.len == 0) &a.head else &a.trailers).* = hd.headers.fields;
                a.end = hd.end_stream;
            },
            .data => |d| if (d.stream_id == id) {
                try body.appendSlice(arena, d.data);
                a.end = d.end_stream;
            },
            .stream_reset => |r| if (r.stream_id == id) switch (r.code) {
                .no_error => a.stop = true,
                .protocol_error => a.reset = "malformed",
                .internal_error => a.reset = "internal",
                .cancel => a.reset = "canceled",
                .refused_stream => a.reset = "refused",
                else => a.reset = "other",
            },
            else => {},
        };
        a.body = body.items;
        return a;
    }
};

/// The options of `h2_server` with every shared one from `o`.
pub fn h2Options(o: mux.Options) h2_server.Options {
    var out: h2_server.Options = .{ .handler = o.handler };
    inline for (@typeInfo(mux.Options).@"struct".field_names) |n| @field(out, n) = @field(o, n);
    return out;
}

/// `dispatched` false: the handler runs on the connection's task.
pub fn overH2(arena: Allocator, sc: Scenario, probe: *Probe, io: ?std.Io, dispatched: bool) ![]const u8 {
    var threads: Threads = .{ .io = io };
    defer threads.join();
    var opts = options(sc, probe);
    if (dispatched) opts.dispatcher = threads.dispatcher();
    var peer: Peer = .init(.{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const id = try peer.conn.startStream(&peer.wire, sc.fields, !sc.open and sc.body.len == 0 and sc.trailers.len == 0);
    for (sc.body, 1..) |b, i|
        try peer.conn.sendData(&peer.wire, id, b, !sc.open and i == sc.body.len and sc.trailers.len == 0);
    if (sc.trailers.len != 0) try peer.conn.sendHeaders(&peer.wire, id, sc.trailers, true);
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer.Allocating = .init(arena);
    var with_hook = h2Options(opts);
    with_hook.on_detached_idle = Probe.onIdle;
    with_hook.on_detached_idle_ctx = probe;
    h2_server.serve(testing.allocator, with_hook, &in, &out.writer);
    return (try peer.answer(arena, id, out.written())).text(arena);
}

/// Runs each handler on a thread of its own. `spawn` is called with the gate
/// held, so nothing here needs a lock.
pub const Threads = struct {
    list: std.ArrayList(std.Thread) = .empty,
    cap: u32 = std.math.maxInt(u32),
    /// `Dispatcher.io`: the waits park as they do for fibers.
    io: ?std.Io = null,

    pub fn dispatcher(t: *Threads) mux.Dispatcher {
        return .{ .ctx = t, .spawn = spawn, .max_concurrent_handlers = 64, .io = t.io };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        if (t.list.items.len >= t.cap) return false;
        t.list.ensureUnusedCapacity(testing.allocator, 1) catch return false;
        t.list.appendAssumeCapacity(std.Thread.spawn(.{}, run, .{task}) catch return false);
        return true;
    }

    fn run(task: mux.Task) void {
        task.func(task.ctx);
    }

    /// After the connection let its handlers go.
    pub fn join(t: *Threads) void {
        for (t.list.items) |th| th.join();
        t.list.deinit(testing.allocator);
    }
};
