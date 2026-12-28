// SPDX-License-Identifier: MIT

//! Test only: requests and the answers they get, for every protocol served
//! through `mux.zig`. The HTTP/2 server and the model of `mux_test.zig` run
//! them; a protocol module runs them over its own connection and compares with
//! `overH2`. `http.mux_scenarios` is there in test builds only. An answer is
//! written down without its framing, so one text holds for all of them, with
//! `want_h3` where HTTP/3 has to differ. `overH1` runs the same table over the
//! HTTP/1.1 server; `h1` says where that one differs, or has no such request.

const std = @import("std");
const testing = std.testing;
const http = @import("root.zig");
const mux = @import("mux.zig");
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const Server = @import("Server.zig");
const httptest = @import("httptest.zig");
const gzip = @import("gzip.zig");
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
    /// The request is still being handed over: `ignores` does not answer yet.
    handing_over: std.atomic.Value(bool) = .init(false),
    /// The test lets a handler go on.
    go: std.atomic.Value(u32) = .init(0),
    /// The response a handler left open. Whoever may push to it ends it.
    left_open: std.atomic.Value(u64) = .init(0),
    /// That response may take no octets any more: see `pushMore`.
    nothing_more: std.atomic.Value(bool) = .init(false),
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
        p.pushMore(d);
        d.close(@intCast(p.left_open.load(.monotonic)));
        return .proceed;
    }

    /// What the client must not see, if the response has to have ended.
    pub fn pushMore(p: *Probe, d: mux.Detached) void {
        if (p.nothing_more.load(.monotonic)) d.push(@intCast(p.left_open.load(.monotonic)), "later") catch {};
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
    h1: OverH1 = .same,

    pub const OverH1 = union(enum) {
        same,
        /// The answer over HTTP/1.1, and the reason beside it.
        want: []const u8,
        /// HTTP/1.1 cannot ask this.
        none,
    };

    fn nothing(_: *mux.Options) void {}

    /// The handler returns before the response ends.
    pub fn leavesOpen(sc: Scenario) bool {
        for (sc.fields) |f| if (std.mem.eql(u8, f.name, ":path") and std.mem.endsWith(u8, f.value, "open")) return true;
        return sc.handler == &handlers.leavesOpen;
    }

    /// Whether `on_error` hears of it is a matter of timing: the request turns
    /// out malformed while its handler runs, or before that begins.
    pub fn hookVaries(sc: Scenario) bool {
        return sc.set == &set.streaming and std.mem.eql(u8, sc.want, "reset malformed");
    }
};

/// What a peer has of the answer, without how it was framed.
pub const Answer = struct {
    /// Of all interim heads, one after the other.
    interim: []const F = &.{},
    head: []const F = &.{},
    body: []const u8 = "",
    trailers: []const F = &.{},
    end: bool = false,
    reset: ?[]const u8 = null,
    stop: bool = false,

    pub fn text(a: Answer, arena: Allocator) ![]const u8 {
        var w: Writer.Allocating = .init(arena);
        for ([_][]const F{ a.interim, a.head }) |fields| for (fields) |f| {
            const starts = std.mem.eql(u8, f.name, ":status");
            try w.writer.print("{s}{s}={s}", .{ if (starts) " | " else " ", f.name, f.value });
        };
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

/// A POST with these `content-length` lines.
fn declares(comptime lengths: []const []const u8) []const F {
    comptime var more: []const F = &.{};
    inline for (lengths) |l| more = more ++ &[_]F{.{ .name = "content-length", .value = l }};
    return head("POST", "/", more);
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

    /// What the head says of the body, and how long it was.
    pub fn bodyLength(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const said = req.head.bodyLength();
        const n = try req.reader().discardRemaining();
        try rw.writer().print("{t} {d}", .{ said, n });
        if (said == .known) try testing.expectEqual(n, said.known);
    }

    /// Answers without reading.
    pub fn ignores(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        // On a thread of its own it could answer whole before the request ended
        // and was found malformed.
        while (Probe.of(req).handing_over.load(.acquire)) std.Thread.yield() catch {};
        try rw.writeAll("enough");
    }

    pub fn leavesOpen(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("early");
        try rw.flush();
        Probe.of(req).left_open.store(req.stream_id.?, .monotonic);
        rw.detach();
    }

    /// The head by itself, then what the path says.
    pub fn commits(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p = req.path;
        if (std.mem.eql(u8, p, "/204")) rw.setStatus(204);
        if (std.mem.eql(u8, p, "/304")) rw.setStatus(304);
        if (std.mem.eql(u8, p, "/empty")) try rw.setHeader("Content-Length", "0");
        if (std.mem.eql(u8, p, "/length")) try rw.setHeader("Content-Length", "5");
        if (std.mem.startsWith(u8, p, "/trailer")) try rw.declareTrailers(&.{"x-end"});
        if (std.mem.eql(u8, p, "/buffered")) try rw.writeAll("he");
        try rw.commitHead();
        try testing.expect(rw.headSent());
        try testing.expectError(error.HeadersSent, rw.setHeader("X-Late", "1"));
        try rw.commitHead();
        if (std.mem.eql(u8, p, "/fails")) return error.Broken;
        if (std.mem.eql(u8, p, "/open") or std.mem.eql(u8, req.query, "open")) {
            Probe.of(req).left_open.store(req.stream_id orelse 0, .monotonic);
            Probe.of(req).nothing_more.store(req.method == .head or rw.status != 200, .monotonic);
            return rw.detach();
        }
        if (std.mem.eql(u8, p, "/length") or std.mem.eql(u8, p, "/trailer-body")) try rw.writeAll("hello");
        if (std.mem.eql(u8, p, "/buffered")) {
            try rw.writeAll("ll");
            try rw.commitHead();
            try rw.writeAll("o");
        }
        if (std.mem.startsWith(u8, p, "/trailer")) try rw.setTrailer("x-end", "1");
    }

    /// Leaves a response open before anything of it is sent.
    pub fn leavesUnbegun(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        Probe.of(req).left_open.store(req.stream_id orelse 0, .monotonic);
        Probe.of(req).nothing_more.store(true, .monotonic);
        try rw.setHeader("X-Name", "v");
        rw.detach();
    }

    /// An event stream left open: decided before its head, or behind it.
    pub fn events(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const early = std.mem.eql(u8, req.path, "/early");
        Probe.of(req).left_open.store(req.stream_id orelse 0, .monotonic);
        Probe.of(req).nothing_more.store(!early, .monotonic);
        try rw.setHeader("Content-Type", "text/event-stream");
        if (early) rw.detach();
        try rw.writeAll("data: 1\n\n");
        try rw.flush();
        rw.detach();
    }

    /// Ends the response by itself; what it writes behind that is not taken.
    pub fn writesOn(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("x");
        if (std.mem.eql(u8, req.path, "/pieces")) try rw.flush();
        try rw.end();
        try rw.end();
        rw.writeAll("more") catch {};
        try testing.expectError(error.WriteFailed, rw.flush());
    }

    /// Its encoder loses "b"; it goes on as if that had worked.
    pub fn losesOctets(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.setHeader("Content-Type", "text/plain");
        try rw.writeAll("a");
        try rw.flush();
        try rw.writeAll("b");
        try testing.expectError(error.WriteFailed, rw.flush());
        rw.writeAll("c") catch {};
        rw.flush() catch {};
        rw.end() catch {};
    }

    /// Goes on as if its own `end` had worked.
    pub fn endsShort(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.setHeader("Content-Length", "9");
        try rw.writeAll("x");
        rw.end() catch {};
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

    const hint: http.Header = .{ .name = "Link", .value = " </a.css>; rel=preload" };

    pub fn hints(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(203);
        try rw.setHeader("X-Name", "v");
        try rw.sendInterim(103, &.{ hint, .{ .name = "X-A", .value = "1" } });
        try rw.sendInterim(103, &.{hint});
        try rw.writeAll("hello");
    }

    /// Invites the body by hand, then reads it.
    pub fn invites(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.sendInterim(100, &.{});
        return echo(req, rw);
    }

    /// Everything `sendInterim` refuses. None of it leaves a trace.
    pub fn badHints(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        for ([_]u16{ 0, 99, 101, 200 }) |status|
            try testing.expectError(error.BadStatus, rw.sendInterim(status, &.{hint}));
        for ([_]http.Header{
            .{ .name = "a b", .value = "1" },
            .{ .name = "x", .value = "1\r\ny: 2" },
            .{ .name = "Content-Length", .value = "0" },
            .{ .name = "trailer", .value = "x" },
            .{ .name = "Transfer-Encoding", .value = "chunked" },
            .{ .name = "Connection", .value = "close" },
            .{ .name = "Upgrade", .value = "x" },
        }) |bad| try testing.expectError(error.InvalidHeader, rw.sendInterim(103, &.{ hint, bad }));
        const many: [33]http.Header = @splat(hint);
        try testing.expectError(error.TooManyHeaders, rw.sendInterim(103, &many));
        for (0..Server.ResponseWriter.max_interim) |_| try rw.sendInterim(199, &.{});
        try testing.expectError(error.TooManyInterim, rw.sendInterim(103, &.{hint}));
        try rw.commitHead();
        try testing.expectError(error.HeadersSent, rw.sendInterim(103, &.{hint}));
        try rw.writeAll("fine");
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

    /// A length of its own under a 2xx.
    pub fn ownLength(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.setHeader("Content-Length", "0");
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
    var scratch: gzip.Scratch = undefined;
    pub fn compress(o: *mux.Options) void {
        o.compression = .{ .min_size = 1 };
        o.gzip_scratch = &scratch;
    }
    pub fn lossy(o: *mux.Options) void {
        compress(o);
        o.encoder_provider = Lossy.provider();
    }
    pub fn connect(o: *mux.Options) void {
        o.allow_connect = true;
    }
};

/// "hello" as a gzip member with one stored block.
const hello_gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" ++ "\x01\x05\x00\xfa\xffhello" ++
    "\x86\xa6\x10\x36\x05\x00\x00\x00";

/// A coding that changes nothing and whose second flush fails.
const Lossy = struct {
    var w: Writer = undefined;
    var dst: *Writer = undefined;
    var flushes: u32 = 0;

    fn provider() Server.EncoderProvider {
        return .init("lossy", &w, acquire, release);
    }
    fn acquire(_: *anyopaque) ?Server.Encoder {
        return .{ .name = "lossy", .ctx = &w, .begin = begin, .finish = finish };
    }
    fn release(_: *anyopaque, _: Server.Encoder) void {}
    fn begin(_: *anyopaque, to: *Writer, _: ?u64) Writer.Error!*Writer {
        dst = to;
        flushes = 0;
        w = .{ .buffer = &.{}, .vtable = &.{ .drain = drain, .flush = flush } };
        return &w;
    }
    fn drain(_: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        if (flushes == 1) return Writer.countSplat(data, splat);
        return dst.writeSplat(data, splat);
    }
    fn flush(_: *Writer) Writer.Error!void {
        flushes += 1;
        if (flushes == 2) return error.WriteFailed;
    }
    fn finish(_: *anyopaque) Writer.Error!void {}
};

const gzip_too: F = .{ .name = "accept-encoding", .value = "gzip" };

const refused_h1: Scenario.OverH1 = .{ .want = ":status=400 content-type=text/plain content-length=12 | Bad Request\n | end" };

/// HTTP/1.1 is out where a request never ends, where only fields of the other
/// two can be wrong in this way, where the handler runs first and does not look
/// at a body or trailers that are wrong, and where it is the one to take a
/// CONNECT over.
pub const scenarios = [_]Scenario{
    .{ .name = "a small GET", .fields = get("/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | hello | end" },
    .{ .name = "path, query and host", .fields = get("/a/../b?x=1", &.{}), .handler = handlers.target, .want = ":status=200 content-length=16 | /b x=1 a.example | end" },
    .{ .name = "HEAD has the head only", .fields = head("HEAD", "/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | end" },
    .{ .name = "204", .fields = get("/", &.{}), .handler = handlers.noContent, .want = ":status=204 | end" },
    .{ .name = "304", .fields = get("/", &.{}), .handler = handlers.notModified, .want = ":status=304 etag=\"1\" | end" },
    .{ .name = "a head by itself, and no body", .fields = get("/", &.{}), .handler = handlers.commits, .want = ":status=200 | end" },
    .{ .name = "HEAD, a head by itself", .fields = head("HEAD", "/length", &.{}), .handler = handlers.commits, .want = ":status=200 content-length=5 | end" },
    .{ .name = "204, a head by itself", .fields = get("/204", &.{}), .handler = handlers.commits, .want = ":status=204 | end" },
    .{ .name = "304, a head by itself", .fields = get("/304", &.{}), .handler = handlers.commits, .want = ":status=304 | end" },
    .{ .name = "a head by itself with a length of 0", .fields = get("/empty", &.{}), .handler = handlers.commits, .want = ":status=200 content-length=0 | end" },
    .{ .name = "a head by itself, then the body it declares", .fields = get("/length", &.{}), .handler = handlers.commits, .want = ":status=200 content-length=5 | hello | end" },
    .{ .name = "a head by itself, then trailers", .fields = get("/trailer", &.{}), .handler = handlers.commits, .want = ":status=200 trailer=x-end | x-end=1 | end" },
    .{ .name = "a head by itself, then a body and trailers", .fields = get("/trailer-body", &.{}), .handler = handlers.commits, .want = ":status=200 trailer=x-end | hello | x-end=1 | end" },
    .{ .name = "a head committed behind octets of the body", .fields = get("/buffered", &.{}), .handler = handlers.commits, .want = ":status=200 | hello | end" },
    .{ .name = "a head by itself, then an error", .fields = get("/fails", &.{}), .handler = handlers.commits, .want = ":status=200 | reset internal" },
    .{ .name = "a head by itself, left open", .fields = get("/open", &.{}), .handler = handlers.commits, .want = ":status=200 | end", .h1 = .none },
    .{ .name = "HEAD, left open", .fields = head("HEAD", "/length?open", &.{}), .handler = handlers.commits, .want = ":status=200 content-length=5 | end" },
    .{ .name = "204, left open", .fields = get("/204?open", &.{}), .handler = handlers.commits, .want = ":status=204 | end" },
    .{ .name = "304, left open", .fields = get("/304?open", &.{}), .handler = handlers.commits, .want = ":status=304 | end" },
    .{ .name = "HEAD, left open before its head", .fields = head("HEAD", "/?open", &.{}), .handler = handlers.leavesUnbegun, .want = ":status=200 x-name=v | end" },
    .{ .name = "compressed, left open", .fields = get("/?open", &.{gzip_too}), .handler = handlers.events, .set = set.compress, .want = ":status=200 content-type=text/event-stream vary=Accept-Encoding content-encoding=gzip | \x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03JI,I\xb4R0\xe4\xe2\x02\x08 \x80\x00\x03\x00\xce\xcdxT\x09\x00\x00\x00 | end" },
    .{ .name = "left open before it could be compressed", .fields = get("/early?open", &.{gzip_too}), .handler = handlers.events, .set = set.compress, .want = ":status=200 content-type=text/event-stream vary=Accept-Encoding | data: 1\n\n | end", .h1 = .none },
    .{ .name = "octets behind the end", .fields = get("/", &.{}), .handler = handlers.writesOn, .want = ":status=200 content-length=1 | x | end" },
    .{ .name = "octets behind the end of one in pieces", .fields = get("/pieces", &.{}), .handler = handlers.writesOn, .want = ":status=200 | x | end" },
    .{ .name = "an end that failed", .fields = get("/", &.{}), .handler = handlers.endsShort, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "octets lost in the encoder", .fields = get("/", &.{.{ .name = "accept-encoding", .value = "lossy" }}), .handler = handlers.losesOctets, .set = set.lossy, .want = ":status=200 content-type=text/plain vary=Accept-Encoding content-encoding=lossy | a | reset internal", .want_h3 = ":status=200 content-type=text/plain vary=Accept-Encoding content-encoding=lossy | reset internal" },
    .{ .name = "a response in many pieces", .fields = get("/", &.{}), .handler = handlers.long, .want = ":status=200 | 10000 octets 1634b90d | end" },
    .{ .name = "a body, its trailers, and trailers back", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "the same while it arrives", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .set = set.streaming, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "malformed: a fragment in the path", .fields = get("/public#/../admin", &.{}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a fragment behind the query", .fields = get("/b?x=1#f", &.{}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "an escaped # is data", .fields = get("/a%23?%23", &.{}), .handler = handlers.target, .want = ":status=200 content-length=19 | /a%23 %23 a.example | end" },
    .{ .name = "malformed: a pseudo-header in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{ .{ .name = "x-sum", .value = "3" }, .{ .name = ":path", .value = "/x" } }, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a line break in a trailer", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "x-sum", .value = "3\r\nx: 4" }}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a connection header in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "keep-alive", .value = "1" }}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: te in the trailers", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{.{ .name = "te", .value = "trailers" }}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "a gzip body", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "gzip" }}), .body = &.{hello_gzip}, .handler = handlers.echo, .set = set.gunzip, .want = ":status=200 trailer=x-end | hello | x-end=none | end" },
    .{ .name = "an encoding nobody decodes", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "br" }}), .body = &.{"x"}, .handler = handlers.unreachable_, .want = ":status=415 content-type=text/plain content-length=23 | Unsupported Media Type\n | end" },
    .{ .name = "white space around values", .fields = get("/", &.{}), .handler = handlers.padded, .want = ":status=200 x-one=a b x-two= set-cookie=c=1 x-three=s x-four=l trailer=x-end | body | x-end=3 | end" },
    .{ .name = "alt-svc and server", .fields = get("/", &.{}), .handler = handlers.noContent, .set = set.altSvc, .want = ":status=204 server=s alt-svc=h3=\":443\" | end" },
    .{ .name = "the same with white space around them", .fields = get("/", &.{}), .handler = handlers.noContent, .set = set.padded, .want = ":status=204 server=s alt-svc=h3=\":443\" | end" },
    .{ .name = "the server's own answers carry them too", .fields = get("/%00", &.{}), .handler = handlers.unreachable_, .set = set.altSvc, .want = ":status=400 server=s alt-svc=h3=\":443\" content-type=text/plain content-length=12 | Bad Request\n | end" },
    .{ .name = "an error before the head", .fields = get("/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "HEAD, a request the server refuses", .fields = head("HEAD", "/%00", &.{}), .handler = handlers.unreachable_, .want = ":status=400 content-type=text/plain content-length=12 | end" },
    .{ .name = "HEAD, an error before the head", .fields = head("HEAD", "/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | end" },
    .{ .name = "HEAD, a body over the cap", .fields = head("HEAD", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | end | stop", .h1 = .none },
    .{ .name = "a 1xx status set by the handler", .fields = get("/", &.{}), .handler = handlers.interim, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "early hints", .fields = get("/", &.{}), .handler = handlers.hints, .want = ":status=103 link=</a.css>; rel=preload x-a=1 | :status=103 link=</a.css>; rel=preload | :status=203 x-name=v content-length=5 | hello | end" },
    .{ .name = "HEAD, early hints", .fields = head("HEAD", "/", &.{}), .handler = handlers.hints, .want = ":status=103 link=</a.css>; rel=preload x-a=1 | :status=103 link=</a.css>; rel=preload | :status=203 x-name=v content-length=5 | end" },
    .{ .name = "a 100 of the handler", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two" }, .handler = handlers.invites, .set = set.streaming, .want = ":status=100 | :status=200 trailer=x-end | one two | x-end=none | end" },
    .{ .name = "interim responses nobody may send", .fields = get("/", &.{}), .handler = handlers.badHints, .want = ":status=199 | :status=199 | :status=199 | :status=199 | :status=200 | fine | end" },
    .{ .name = "an error after it", .fields = get("/", &.{}), .handler = handlers.failsLate, .want = ":status=200 | part | reset internal", .want_h3 = ":status=200 | reset internal" }, // a reset may overtake octets taken before it
    .{ .name = "a body over the cap", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop", .h1 = .none }, // HTTP/2 ends the connection instead
    .{ .name = "a body over the cap, more of it to come", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .open = true, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop", .h1 = .none },
    .{ .name = "an answer before the request ended", .fields = head("POST", "/", &.{}), .body = &.{"some"}, .open = true, .handler = handlers.ignores, .set = set.streaming, .want = ":status=200 content-length=6 | enough | end | stop", .h1 = .none },
    .{ .name = "a response left open", .fields = get("/", &.{}), .handler = handlers.leavesOpen, .want = ":status=200 | early | end", .h1 = .none },
    .{ .name = "a response left open before the request ended", .fields = head("POST", "/", &.{}), .body = &.{"some"}, .open = true, .handler = handlers.leavesOpen, .set = set.streaming, .want = ":status=200 | early | end | stop", .h1 = .none },
    .{ .name = "a tunnel", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .body = &.{ "ping ", "pong" }, .handler = handlers.tunnel, .set = set.connect, .want = ":status=200 | ping pong | end", .h1 = .none },
    .{ .name = "a tunnel nobody allowed", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .handler = handlers.unreachable_, .want = ":status=501 content-type=text/plain content-length=16 | Not Implemented\n | end", .h1 = .none },
    .{ .name = "malformed: no path", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a" } }, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a pseudo-header twice", .fields = get("/", &.{.{ .name = ":path", .value = "/" }}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a connection header", .fields = get("/", &.{.{ .name = "connection", .value = "close" }}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: upper case", .fields = get("/", &.{.{ .name = "X-Up", .value = "1" }}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: a line break in a value", .fields = get("/", &.{.{ .name = "x", .value = "1\r\nevil: 2" }}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: host is not the authority", .fields = get("/", &.{.{ .name = "host", .value = "other" }}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: content-length is not the body", .fields = head("POST", "/", &.{.{ .name = "content-length", .value = "3" }}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "a declared length", .fields = declares(&.{"4"}), .body = &.{ "fo", "ur" }, .handler = handlers.echo, .want = ":status=200 trailer=x-end | four | x-end=none | end" },
    .{ .name = "what the head says of no body", .fields = get("/", &.{}), .handler = handlers.bodyLength, .want = ":status=200 content-length=6 | none 0 | end" },
    .{ .name = "of no body, on a server that streams", .fields = get("/", &.{}), .handler = handlers.bodyLength, .set = set.streaming, .want = ":status=200 content-length=6 | none 0 | end" },
    .{ .name = "of one with a length, while it arrives", .fields = declares(&.{"4"}), .body = &.{ "fo", "ur" }, .handler = handlers.bodyLength, .set = set.streaming, .want = ":status=200 content-length=7 | known 4 | end" },
    .{ .name = "of one without, while it arrives", .fields = head("POST", "/", &.{}), .body = &.{ "fo", "ur" }, .handler = handlers.bodyLength, .set = set.streaming, .want = ":status=200 content-length=9 | unknown 4 | end" },
    .{ .name = "of one without that was collected", .fields = head("POST", "/", &.{}), .body = &.{ "fo", "ur" }, .handler = handlers.bodyLength, .want = ":status=200 content-length=7 | known 4 | end", .h1 = .{ .want = ":status=200 content-length=9 | unknown 4 | end" } }, // it is not collected there
    .{ .name = "the same length twice", .fields = declares(&.{ "4", "4" }), .body = &.{"four"}, .handler = handlers.echo, .want = ":status=200 trailer=x-end | four | x-end=none | end" },
    .{ .name = "malformed: two lengths", .fields = declares(&.{ "4", "5" }), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "malformed: a length that is none, and one", .fields = declares(&.{ "x", "4" }), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "malformed: a sign before the length", .fields = declares(&.{"+4"}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "malformed: a list of lengths", .fields = declares(&.{"4, 4"}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "malformed: an empty length", .fields = declares(&.{""}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "malformed: a body shorter than declared", .fields = declares(&.{"5"}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "malformed: no body where one is declared", .fields = declares(&.{"5"}), .handler = handlers.unreachable_, .want = "reset malformed", .h1 = .none },
    .{ .name = "a body shorter than declared, while it arrives", .fields = declares(&.{"5"}), .body = &.{"four"}, .handler = handlers.echo, .set = set.streaming, .want = "reset malformed", .h1 = refused_h1 },
    .{ .name = "a body longer than declared, while it arrives", .fields = declares(&.{"3"}), .body = &.{"four"}, .handler = handlers.echo, .set = set.streaming, .want = "reset malformed", .h1 = .{ .want = ":status=200 trailer=x-end | fou | x-end=none | end" } }, // the rest is the next request there
    .{ .name = "a wrong length and nobody who reads", .fields = declares(&.{"5"}), .body = &.{"four"}, .handler = handlers.ignores, .set = set.streaming, .want = "reset malformed", .h1 = .none },
    .{ .name = "the end where a body is declared, while it arrives", .fields = declares(&.{"5"}), .handler = handlers.ignores, .set = set.streaming, .want = "reset malformed", .h1 = .none },
    .{ .name = "trailers where more of the body is declared", .fields = declares(&.{"5"}), .body = &.{"four"}, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.ignores, .set = set.streaming, .want = "reset malformed", .h1 = .none },
    .{ .name = "a tunnel with a length of the handler", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .handler = handlers.ownLength, .set = set.connect, .want = ":status=200 | end" },
    .{ .name = "no authority at all", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" } }, .handler = handlers.target, .want = ":status=200 content-length=4 | /  - | end", .want_h3 = "reset malformed", .h1 = .none }, // RFC 9114 §4.3.1 asks for one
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
        var interim: std.ArrayList(F) = .empty;
        for (p.events.items) |ev| switch (ev) {
            .headers => |hd| if (hd.stream_id == id) {
                const first = hd.headers.fields[0];
                if (std.mem.eql(u8, first.name, ":status") and first.value[0] == '1') {
                    try interim.appendSlice(arena, hd.headers.fields);
                    continue;
                }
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
        a.interim = interim.items;
        return a;
    }
};

/// The options of `h2_server` with every shared one from `o`.
pub fn h2Options(o: mux.Options) h2_server.Options {
    var out: h2_server.Options = .{ .handler = o.handler };
    inline for (@typeInfo(mux.Options).@"struct".field_names) |n| {
        if (comptime std.mem.eql(u8, n, "connect_protocols")) continue;
        @field(out, n) = @field(o, n);
    }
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

// ── the HTTP/1.1 server ─────────────────────────────────────────────────────

/// The request as HTTP/1.1 has it: chunked unless it declares its length.
fn h1Request(arena: Allocator, sc: Scenario) ![]const u8 {
    var w: Writer.Allocating = .init(arena);
    var method: []const u8 = "";
    var path: ?[]const u8 = null;
    var authority: []const u8 = "";
    var declared = false;
    for (sc.fields) |f| {
        if (std.mem.eql(u8, f.name, ":method")) method = f.value;
        if (std.mem.eql(u8, f.name, ":path")) path = f.value;
        if (std.mem.eql(u8, f.name, ":authority")) authority = f.value;
        if (std.mem.eql(u8, f.name, "content-length")) declared = true;
    }
    try w.writer.print("{s} {s} HTTP/1.1\r\nHost: {s}\r\n", .{ method, path orelse authority, authority });
    for (sc.fields) |f| if (f.name[0] != ':') try w.writer.print("{s}: {s}\r\n", .{ f.name, f.value });
    const chunked = !declared and path != null and (sc.body.len != 0 or sc.trailers.len != 0);
    try w.writer.writeAll(if (chunked) "Transfer-Encoding: chunked\r\n\r\n" else "\r\n");
    for (sc.body) |b| if (chunked) try w.writer.print("{x}\r\n{s}\r\n", .{ b.len, b }) else try w.writer.writeAll(b);
    if (chunked) {
        try w.writer.writeAll("0\r\n");
        for (sc.trailers) |f| try w.writer.print("{s}: {s}\r\n", .{ f.name, f.value });
        try w.writer.writeAll("\r\n");
    }
    return w.written();
}

fn h1Fields(arena: Allocator, status: ?u16, lines: []const u8) ![]const F {
    var list: std.ArrayList(F) = .empty;
    if (status) |s| try list.append(arena, .{ .name = ":status", .value = try arena.print("{d}", .{s}) });
    var it = std.mem.splitSequence(u8, lines, "\r\n");
    while (it.next()) |line| {
        const at = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = try std.ascii.allocLowerString(arena, line[0..at]);
        // What only frames the message.
        if (std.mem.eql(u8, name, "connection") or std.mem.eql(u8, name, "transfer-encoding")) continue;
        try list.append(arena, .{ .name = name, .value = std.mem.trim(u8, line[at + 1 ..], " \t") });
    }
    return list.items;
}

/// The answer over HTTP/1.1. A response cut short counts as reset, and what the
/// server answers to octets behind the request is named after it.
pub fn overH1(arena: Allocator, sc: Scenario, probe: *Probe) ![]const u8 {
    const o = options(sc, probe);
    var opts: Server.StreamOptions = .{ .handler = o.handler };
    inline for (@typeInfo(mux.Options).@"struct".field_names) |n| {
        if (@hasField(Server.StreamOptions, n)) @field(opts, n) = @field(o, n);
    }
    var rec = try httptest.record(testing.allocator, opts, try h1Request(arena, sc), .{});
    defer rec.deinit();
    var out: Writer.Allocating = .init(arena);
    var interim: std.ArrayList(F) = .empty;
    var over = false;
    for (rec.responses) |r| {
        if (over) {
            try out.writer.print(" | then {d}", .{r.status});
            continue;
        }
        const end_of_head = std.mem.find(u8, r.raw, "\r\n\r\n").?;
        const start_line = std.mem.find(u8, r.raw, "\r\n").?;
        const fields = try h1Fields(arena, r.status, r.raw[start_line..end_of_head]);
        if (r.status < 200) {
            try interim.appendSlice(arena, fields);
            continue;
        }
        over = true;
        const a: Answer = .{
            .interim = interim.items,
            .head = fields,
            .body = if (rec.tunnel.len != 0) rec.tunnel else r.body,
            .trailers = try h1Fields(arena, null, r.trailers),
            .end = r.complete,
            .reset = if (r.complete) null else "internal",
        };
        try out.writer.writeAll(try a.text(arena));
    }
    return out.written();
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
