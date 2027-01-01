// SPDX-License-Identifier: MIT

//! The limits of one route's body over HTTP/1.1 (`Server.Options.body_limits`,
//! `Server.StreamOptions.body_limits`): the size wherever a stream is served,
//! the clocks on a `Server` with a socket.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const Server = @import("Server.zig");

const none = std.math.maxInt(u64);
const ms = std.time.ns_per_ms;

const Site = struct {
    /// How often the hook was asked, and how often the handler ran.
    var asked: u32 = 0;
    var runs: u32 = 0;
    /// What the hook saw of the last request it was asked for.
    var saw_buf: [256]u8 = undefined;
    var saw: []const u8 = "";

    fn limits(_: ?*anyopaque, p: Server.RequestPreview) Server.BodyLimits {
        asked += 1;
        saw = std.mem.print(&saw_buf, "{s} {s} {s} {s} {s} {s} {d}", .{
            if (p.method()) |m| @tagName(m) else "-",
            p.path(),
            p.get(":path") orelse "-",
            p.get(":authority") orelse "-",
            p.get(":scheme") orelse "-",
            p.get("x-kind") orelse "-",
            p.fields.len,
        }) catch "too long";
        const path = p.path();
        if (std.mem.eql(u8, path, "/large")) return .{ .max_bytes = 64 };
        if (std.mem.eql(u8, path, "/small")) return .{ .max_bytes = 8 };
        if (std.mem.eql(u8, path, "/any")) return .{ .max_bytes = none };
        // The clocks (a `Server` with a socket).
        if (std.mem.eql(u8, path, "/quiet") or std.mem.eql(u8, path, "/quiet-unread")) return .{ .timeout = 0 };
        if (std.mem.eql(u8, path, "/patient")) return .{ .timeout = 900 * ms, .rate = 0 };
        if (std.mem.eql(u8, path, "/stalls")) return .{ .timeout = 900 * ms };
        if (std.mem.eql(u8, path, "/rated")) return .{ .timeout = 300 * ms, .rate = 500 };
        return .{};
    }

    /// Answers with the octets of the body it read: all of them, or none on a
    /// path that ends in "-unread".
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        runs += 1;
        if (std.mem.endsWith(u8, req.path, "-unread")) return rw.writer().writeAll("0");
        const n = try req.reader().discardRemaining();
        try rw.writer().print("{d}", .{n});
    }
};

const Body = union(enum) { length: usize, chunked: usize, absent };

fn request(arena: std.mem.Allocator, target: []const u8, more: []const u8, body: Body) ![]const u8 {
    var w: Writer.Allocating = .init(arena);
    try w.writer.print("POST {s} HTTP/1.1\r\nHost: t\r\n{s}", .{ target, more });
    switch (body) {
        .absent => try w.writer.writeAll("\r\n"),
        .length => |n| {
            try w.writer.print("Content-Length: {d}\r\n\r\n", .{n});
            try w.writer.splatByteAll('b', n);
        },
        .chunked => |n| {
            try w.writer.print("Transfer-Encoding: chunked\r\n\r\n{x}\r\n", .{n});
            try w.writer.splatByteAll('b', n);
            try w.writer.writeAll("\r\n0\r\n\r\n");
        },
    }
    return w.written();
}

/// What a connection with the limit `max_body` answers to `wire`.
fn served(arena: std.mem.Allocator, max_body: ?u64, wire: []const u8) ![]const u8 {
    return servedOver(arena, max_body, wire, false);
}

/// `served`, on a connection that is said to be under TLS or not.
fn servedOver(arena: std.mem.Allocator, max_body: ?u64, wire: []const u8, tls: bool) ![]const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer.Allocating = .init(arena);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    Server.serveStream(.{
        .handler = Site.handler,
        .server_name = null,
        .is_tls = tls,
        .max_body_bytes = max_body,
        .body_limits = Site.limits,
    }, &in, &out.writer, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.written();
}

fn expectAnswer(arena: std.mem.Allocator, max_body: ?u64, wire: []const u8, status: u16, body: ?[]const u8, runs: u32) !void {
    Site.runs = 0;
    const got = try served(arena, max_body, wire);
    errdefer std.debug.print("{s}\n", .{got});
    var line_buf: [32]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, got, try std.mem.print(&line_buf, "HTTP/1.1 {d} ", .{status})));
    if (body) |b| {
        try testing.expect(std.mem.endsWith(u8, got, b));
        try testing.expect(std.mem.endsWith(u8, got[0 .. got.len - b.len], "\r\n\r\n"));
    }
    try testing.expectEqual(runs, Site.runs);
}

test "body_limits over HTTP/1.1: max_bytes stands in for the connection's limit, above it and below, for a declared length and a chunked body" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const Case = struct { path: []const u8, conn: ?u64, octets: usize, fits: bool };
    for ([_]Case{
        // A route with more than the connection allows.
        .{ .path = "/large", .conn = 16, .octets = 40, .fits = true },
        .{ .path = "/large", .conn = 16, .octets = 64, .fits = true },
        .{ .path = "/large", .conn = 16, .octets = 65, .fits = false },
        // One with less, also on a connection without a limit.
        .{ .path = "/small", .conn = 1 << 20, .octets = 8, .fits = true },
        .{ .path = "/small", .conn = 1 << 20, .octets = 9, .fits = false },
        .{ .path = "/small", .conn = null, .octets = 9, .fits = false },
        // One with none.
        .{ .path = "/any", .conn = 16, .octets = 5000, .fits = true },
        // A route the hook says nothing of keeps the connection's.
        .{ .path = "/other", .conn = 16, .octets = 16, .fits = true },
        .{ .path = "/other", .conn = 16, .octets = 17, .fits = false },
        .{ .path = "/other", .conn = null, .octets = 5000, .fits = true },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var count_buf: [16]u8 = undefined;
        const count = try std.mem.print(&count_buf, "{d}", .{case.octets});
        // A declared length over the limit is refused before the handler
        // runs; a chunked body as it is read, so its handler ran.
        const declared = try request(arena, case.path, "", .{ .length = case.octets });
        const chunked = try request(arena, case.path, "", .{ .chunked = case.octets });
        if (case.fits) {
            try expectAnswer(arena, case.conn, declared, 200, count, 1);
            try expectAnswer(arena, case.conn, chunked, 200, count, 1);
        } else {
            try expectAnswer(arena, case.conn, declared, 413, null, 0);
            try expectAnswer(arena, case.conn, chunked, 413, null, 1);
        }
    }
}

test "body_limits over HTTP/1.1: asked once for a request with a body, before a 100 Continue, with what the other protocols' hooks read" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A request without a body is not asked for; two with one on a connection, once each.
    Site.asked = 0;
    try expectAnswer(arena, 16, try request(arena, "/large", "", .absent), 200, "0", 1);
    try testing.expectEqual(0, Site.asked);
    const two = try std.mem.concat(arena, u8, &.{
        try request(arena, "/large", "", .{ .length = 40 }),
        try request(arena, "/other", "", .{ .length = 3 }),
    });
    const got = try served(arena, 16, two);
    try testing.expectEqual(2, Site.asked);
    try testing.expectEqual(2, std.mem.count(u8, got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n3"));

    // The names of HTTP/2 answer, and a field whatever its case; the target
    // of an absolute form is what follows its authority.
    const wire = "POST http://h.example/large?x=1 HTTP/1.1\r\nHost: h.example\r\nX-Kind: big\r\nContent-Length: 2\r\n\r\nbb";
    try expectAnswer(arena, 16, wire, 200, "2", 1);
    try testing.expectEqualStrings("post /large /large?x=1 h.example http big 0", Site.saw);
    // The scheme is the connection's.
    _ = try servedOver(arena, 16, "PUT /large HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nb", true);
    try testing.expectEqualStrings("put /large /large t https - 0", Site.saw);

    // The path is the one the handler is routed on: a way around in dot
    // segments is the same route.
    try expectAnswer(arena, 1 << 20, try request(arena, "/x/../small", "", .{ .length = 9 }), 413, null, 0);
    try testing.expect(std.mem.startsWith(u8, Site.saw, "post /small /x/../small "));

    // A body that was not invited is not invited by a route that refuses it.
    const expects = try request(arena, "/small", "Expect: 100-continue\r\n", .{ .length = 9 });
    const refused = try served(arena, 16, expects);
    try testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 413 "));
    try testing.expect(std.mem.find(u8, refused, "100 Continue") == null);
    // One it takes is invited when the handler asks for it.
    const invited = try served(arena, 16, try request(arena, "/large", "Expect: 100-continue\r\n", .{ .length = 40 }));
    try testing.expect(std.mem.startsWith(u8, invited, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 "));
}

// ── the clocks, on a `Server` with a socket ─────────────────────────────────

const Log = struct {
    timed_out: std.atomic.Value(u32) = .init(0),

    fn record(ctx: ?*anyopaque, kind: Server.ErrorKind, _: ?anyerror, _: u16, _: ?net.IpAddress) void {
        const l: *Log = @ptrCast(@alignCast(ctx.?));
        if (kind == .timed_out) _ = l.timed_out.fetchAdd(1, .release);
    }

    /// That many connections were ended by a clock. The report comes after
    /// the socket is shut, so a client may see the end first.
    fn expectTimedOut(l: *Log, io: std.Io, n: u32) !void {
        var waited: u32 = 0;
        while (l.timed_out.load(.acquire) < n and waited < 2000) : (waited += 5) try io.sleep(.fromMilliseconds(5), .awake);
        try testing.expectEqual(n, l.timed_out.load(.acquire));
    }
};

fn serve(s: *Server) void {
    s.serve() catch {};
}

/// How a body is sent: `pieces` times `octets`, `gap_ms` before each but the
/// first, and after the last of a body that is left unfinished.
const Pace = struct {
    pieces: usize,
    octets: usize,
    gap_ms: u32,
    /// Octets the head declares beyond what is sent: the client then waits
    /// for the server to give the connection up.
    owed: usize = 0,
};

/// One request to `path` whose body comes as `pace` says. The answer's body,
/// or null when the server ended the connection without one.
fn paced(arena: std.mem.Allocator, io: std.Io, server: *Server, path: []const u8, pace: Pace) !?[]const u8 {
    const s = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wb: [256]u8 = undefined;
    var rb: [1024]u8 = undefined;
    var sw = s.writer(io, &wb);
    var sr = s.reader(io, &rb);
    const w = &sw.interface;
    try w.print("POST {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n", .{ path, pace.pieces * pace.octets + pace.owed });
    try w.flush();
    const piece = try arena.alloc(u8, pace.octets);
    @memset(piece, 'b');
    for (0..pace.pieces) |i| {
        if (i != 0) try io.sleep(.fromMilliseconds(pace.gap_ms), .awake);
        // A connection the server gave up takes no more.
        w.writeAll(piece) catch break;
        w.flush() catch break;
    }
    const answer = sr.interface.allocRemaining(arena, .limited(1 << 16)) catch return null;
    const at = std.mem.find(u8, answer, "\r\n\r\n") orelse return null;
    if (!std.mem.startsWith(u8, answer, "HTTP/1.1 200 ")) return null;
    return answer[at + 4 ..];
}

test "body_limits over HTTP/1.1: a route's timeout and rate stand in for the server's read timeout and request deadline" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: Log = .{};
    var server = Server.init(io, gpa, .{
        .handler = Site.handler,
        .body_limits = Site.limits,
        // One read of a body may stand for 200 ms, and a request has 500 ms.
        .read_timeout_ms = 200,
        .request_timeout_ms = 500,
        .on_error = Log.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serve, .{&server});
    defer t.join();
    defer server.shutdown();

    // The server's own clocks, for a route the hook says nothing of: a read
    // that stands, and a body that never stands but takes too long.
    try testing.expectEqual(null, try paced(arena, io, &server, "/other", .{ .pieces = 1, .octets = 10, .gap_ms = 0, .owed = 10 }));
    try log.expectTimedOut(io, 1);
    // (All of it would be here in 2 s: nothing but the request's deadline ends it.)
    try testing.expectEqual(null, try paced(arena, io, &server, "/other", .{ .pieces = 40, .octets = 10, .gap_ms = 50 }));
    try log.expectTimedOut(io, 2);

    // `timeout = 0`: no clock at all. A pause longer than both.
    try testing.expectEqualStrings("20", (try paced(arena, io, &server, "/quiet", .{ .pieces = 2, .octets = 10, .gap_ms = 800 })).?);

    // `timeout` of 900 ms with `rate = 0`: reads that stand for 300 ms, over
    // 1.2 s in all, are neither late nor too long.
    try testing.expectEqualStrings("50", (try paced(arena, io, &server, "/patient", .{ .pieces = 5, .octets = 10, .gap_ms = 300 })).?);
    // One that stands for longer than that is late.
    try testing.expectEqual(null, try paced(arena, io, &server, "/patient", .{ .pieces = 1, .octets = 10, .gap_ms = 0, .owed = 10 }));
    try log.expectTimedOut(io, 3);

    // `timeout` alone: a read may stand for longer than the server's 200 ms
    // (two of 300 ms, the whole body inside the deadline), and the request's
    // deadline is the server's still (a body that would be whole in 1.1 s).
    try testing.expectEqualStrings("30", (try paced(arena, io, &server, "/stalls", .{ .pieces = 2, .octets = 15, .gap_ms = 300 })).?);
    try testing.expectEqual(null, try paced(arena, io, &server, "/stalls", .{ .pieces = 12, .octets = 10, .gap_ms = 100 }));
    try log.expectTimedOut(io, 4);

    // A rate of 500 octets a second, judged over 300 ms of waiting: a body
    // that brings 4,000 a second may take 1.5 s, three times the request's
    // deadline.
    try testing.expectEqualStrings("6000", (try paced(arena, io, &server, "/rated", .{ .pieces = 15, .octets = 400, .gap_ms = 100 })).?);
    // One that brings 100 a second is late, though no read of it stands for
    // 300 ms and nothing else would end it: all of it would be here in 2 s.
    try testing.expectEqual(null, try paced(arena, io, &server, "/rated", .{ .pieces = 20, .octets = 10, .gap_ms = 100 }));
    try log.expectTimedOut(io, 5);

    // The next request of a connection is under the server's clocks again:
    // after a body of the quiet route, one that stands is ended.
    const s = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wb: [256]u8 = undefined;
    var rb: [1024]u8 = undefined;
    var sw = s.writer(io, &wb);
    var sr = s.reader(io, &rb);
    try sw.interface.writeAll("POST /quiet HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nbb" ++
        "POST /other HTTP/1.1\r\nHost: t\r\nContent-Length: 20\r\n\r\nbb");
    try sw.interface.flush();
    const both = sr.interface.allocRemaining(arena, .limited(1 << 16)) catch "";
    try testing.expectEqual(1, std.mem.count(u8, both, "HTTP/1.1 200 "));
    try log.expectTimedOut(io, 6);

    // What a handler leaves unread of a body is not its route's to wait for:
    // it is read under the server's clocks, the request's deadline among
    // them. The quiet route's handler answers at once; the rest of the body
    // comes in 1.2 s without a pause of 200 ms, and the request after it is
    // not served.
    const d = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer d.close(io);
    var dwb: [256]u8 = undefined;
    var drb: [1024]u8 = undefined;
    var dw = d.writer(io, &dwb);
    var dr = d.reader(io, &drb);
    try dw.interface.writeAll("POST /quiet-unread HTTP/1.1\r\nHost: t\r\nContent-Length: 120\r\n\r\n");
    try dw.interface.flush();
    while (std.mem.find(u8, dr.interface.buffered(), "\r\n\r\n0") == null) try dr.interface.fillMore();
    try testing.expect(std.mem.startsWith(u8, dr.interface.buffered(), "HTTP/1.1 200 "));
    dr.interface.tossBuffered();
    for (0..12) |_| {
        try io.sleep(.fromMilliseconds(100), .awake);
        dw.interface.writeAll("bbbbbbbbbb") catch break;
        dw.interface.flush() catch break;
    }
    if (dw.interface.writeAll("POST /other HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")) |_| {
        dw.interface.flush() catch {};
    } else |_| {}
    const after = dr.interface.allocRemaining(arena, .limited(1 << 16)) catch "";
    try testing.expectEqual(0, std.mem.count(u8, after, "HTTP/1.1 200 "));
    try log.expectTimedOut(io, 7);
}
