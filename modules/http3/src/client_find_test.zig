// SPDX-License-Identifier: MIT

//! `Client` that finds out by `Alt-Svc` who has HTTP/3, over loopback: a server over TCP that says so, and what is
//! there when one goes and looks.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const tlsserver = @import("tlsserver");
const transport = @import("transport.zig");
const code = @import("error_code.zig");
const serve = @import("serve.zig");
const client = @import("client.zig");
const h = @import("serve_harness.zig");
const ch = @import("client_harness.zig");
const Script = ch.Script;

const io = testing.io;
const gpa = testing.allocator;
const Io = std.Io;

/// The origin, over TCP, with whatever `alt-svc` a test wants; and the client.
pub const Origin = struct {
    handler: http.Server.Handler = answer,
    alt_buf: [128]u8 = undefined,
    alt: []const u8 = "",
    /// Another line of the field, in front.
    alt_first: []const u8 = "",
    tls: tlsserver.Config = undefined,
    server: http.Server = undefined,
    thread: std.Thread = undefined,
    tcp: http.Client = undefined,
    h3: client.Client = undefined,
    http: http.Client = undefined,
    url_buf: [128]u8 = undefined,

    /// Which protocol it was, and `alt-used` if it is there.
    pub fn answer(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        if (req.context) |ctx| {
            const o: *Origin = @ptrCast(@alignCast(ctx));
            if (o.alt_first.len != 0) try rw.addHeader("alt-svc", o.alt_first);
            if (o.alt.len != 0) try rw.addHeader("alt-svc", o.alt);
        }
        var body: [64]u8 = undefined;
        const n = try req.reader().readSliceShort(&body);
        try rw.writer().print("{t} {s} {s}", .{ req.protocol, body[0..n], req.header("alt-used") orelse "-" });
    }

    /// In place.
    pub fn init(o: *Origin, options: client.Options, tcp: http.Client.Options, outer: http.Client.Options) !void {
        if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
        o.* = .{ .tls = h.server_tls };
        o.tls.alpn_protocols = &.{ "h2", "http/1.1" };
        o.server = .init(io, gpa, .{ .handler = answer, .context = o, .addr = "127.0.0.1", .port = 0, .tls = .{ .config = &o.tls } });
        errdefer o.server.deinit();
        o.server.bind() catch |err| return @import("testkit").loopbackSkip("no loopback: {t}", .{err});
        o.thread = try std.Thread.spawn(.{}, run, .{&o.server});
        errdefer o.stopServer();
        var inner = tcp;
        inner.tls = .{ .verify = .insecure_no_verify };
        // A stall of a loaded machine is not a hang: only the budget of the whole request tells one.
        inner.connect_timeout_ms = 20_000;
        o.tcp = .init(tcp_io orelse io, gpa, inner);
        errdefer o.tcp.deinit();
        var c = options;
        c.mode = .{ .discover = &o.tcp };
        try o.h3.init(gpa, options_io orelse ch.v4(), c);
        o.http = .init(io, gpa, ch.Rig.with(outer, &o.h3));
    }

    /// Of the client under test.
    pub var options_io: ?Io = null;
    /// Of the client it has for TCP: a test that counts its lookups too gives it a `Watched`.
    pub var tcp_io: ?Io = null;

    fn run(s: *http.Server) void {
        s.serve() catch |err| std.debug.print("tcp: {t}\n", .{err});
    }

    pub fn stopServer(o: *Origin) void {
        o.server.shutdown();
        o.thread.join();
    }

    pub fn deinit(o: *Origin) void {
        o.http.deinit();
        o.h3.deinit();
        o.tcp.deinit();
        o.stopServer();
        o.server.deinit();
    }

    pub fn says(o: *Origin, comptime format: []const u8, args: anytype) void {
        o.alt = std.mem.print(&o.alt_buf, format, args) catch unreachable;
    }

    pub fn url(o: *Origin, host: []const u8) []const u8 {
        return std.mem.print(&o.url_buf, "https://{s}:{d}/", .{ host, o.server.boundAddress().getPort() }) catch unreachable;
    }

    /// What `answer` says over HTTP/3 at `port`. The system may give the server over UDP the number of the one over TCP:
    /// then it is at the origin's own place, and there is no `alt-used`.
    fn overH3(o: *Origin, buf: []u8, port: u16) []const u8 {
        if (port == o.server.boundAddress().getPort()) return "h3  -";
        return std.mem.print(buf, "h3  localhost:{d}", .{port}) catch unreachable;
    }

    pub fn expect(o: *Origin, want: []const u8) !void {
        return o.expectWith(.get, "localhost", .{}, want);
    }

    pub fn expectWith(o: *Origin, method: http.Method, host: []const u8, options: http.Client.RequestOptions, want: []const u8) !void {
        var res = try o.http.request(method, o.url(host), options);
        defer res.deinit();
        const got = try res.readAllAlloc(gpa, 1000);
        defer gpa.free(got);
        try testing.expectEqualStrings(want, got);
    }
};

/// Of tests that must not go over TCP because this machine is slow.
pub const patient: client.Options = blk: {
    var o = ch.plain;
    o.discovery.fallback_ms = 20_000;
    // Nor because a connection over TCP stood first, or a stream was long in coming.
    o.discovery.race_ms = 0;
    o.discovery.full_ms = 0;
    break :blk o;
};

pub fn overH3(p: *Script.Peer, id: transport.StreamId, _: u32) void {
    p.say(id, "200", "over h3");
}

/// Of tests in which nobody answers.
const hasty: client.Options = blk: {
    var o = ch.plain;
    o.discovery.fallback_ms = 30;
    // A test that gives it more time does not get a race with that.
    o.discovery.race_ms = 0;
    break :blk o;
};

test "a socket that breaks: the client goes on over TCP, and does not wait for HTTP/3 first" {
    var script: Script = undefined;
    try script.init(overH3);
    defer script.deinit();
    var o: Origin = undefined;
    // Only a word of the client's own ends the wait for HTTP/3.
    var options = patient;
    options.discovery.fallback_ms = 3_600_000;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
    defer o.deinit();
    o.says("h3=\":{d}\"", .{script.port()});
    try o.expect("h1  -");
    try o.expect("over h3");
    ch.breakSocket(&o.h3);
    try ch.workersLeft(&o.h3);
    for (0..2) |_| try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
}

test "the first answer comes over TCP and says where HTTP/3 is; the next one comes from there, until it is taken back" {
    for ([_]?http.Client.Http2{ null, .alpn() }) |http2| {
        var o: Origin = undefined;
        try o.init(patient, .{ .http2 = http2 }, .{});
        defer o.deinit();
        var s: serve.Server = undefined;
        try h.begin(&s, gpa, h.plain(Origin.answer, &o));
        defer s.deinit();
        const port = s.address().getPort();
        const first = if (http2 == null) "h1  -" else "h2  -";
        try o.expect(first);
        o.says("h2=\":1\", h3=\":{d}\"; ma=60", .{port});
        try o.expect(first);
        var buf: [64]u8 = undefined;
        const over_h3 = o.overH3(&buf, port);
        try o.expect(over_h3);
        try o.expect(over_h3);
        try testing.expectEqual(1, o.h3.stats().connections_opened);
        try testing.expectEqual(2, o.h3.stats().answered);
        // What comes over HTTP/3 has a say, too.
        o.says("clear", .{});
        try o.expect(over_h3);
        try o.expect(first);
        try testing.expectEqual(0, o.h3.stats().fallbacks);

        // Somebody else may know it as well.
        o.says("h3=\":{d}\"", .{port});
        o.h3.learn(try .parse(o.url("LOCALHOST")), o.alt);
        try o.expect(over_h3);
        // Another name is another origin.
        try o.expectWith(.get, "127.0.0.1", .{}, first);
    }
}

test "alt-svc in two lines, HTTP/3 in the second" {
    for ([_]?http.Client.Http2{ null, .alpn() }) |http2| {
        var o: Origin = undefined;
        try o.init(patient, .{ .http2 = http2 }, .{});
        defer o.deinit();
        var s: serve.Server = undefined;
        try h.begin(&s, gpa, h.plain(Origin.answer, &o));
        defer s.deinit();
        o.alt_first = "h2=\":1\"";
        o.says("h3=\":{d}\"", .{s.address().getPort()});
        try o.expect(if (http2 == null) "h1  -" else "h2  -");
        var buf: [64]u8 = undefined;
        // The second time because the answer over HTTP/3 says it in two lines, too.
        for (0..2) |_| try o.expect(o.overH3(&buf, s.address().getPort()));
        try testing.expectEqual(0, o.h3.stats().fallbacks);
    }
}

test "an early request to a server that is no more goes over TCP in the time a new connection has" {
    var e: ch.Early = undefined;
    try e.init();
    var options = patient;
    options.tls.early_data = true;
    options.connections.idle_ms = 60;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.initTls(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "200", "over h3");
        }
    }.on, e.tls);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    for (0..2) |_| {
        try o.expect("over h3");
        try ch.alone(&o.h3);
    }
    try testing.expectEqual(1, o.h3.stats().early);
    s.frozen.store(true, .release);
    // Without this clock the request would end with the handshake's, in an error.
    o.h3.options.discovery.fallback_ms = 30;
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    // Nor is it tried again.
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(2, s.requests.load(.acquire));
}

test "nobody answers over UDP: the request goes over TCP, and the next ones do not try again" {
    var o: Origin = undefined;
    try o.init(hasty, .{}, .{});
    defer o.deinit();
    var deaf = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    o.says("h3=\":{d}\"", .{deaf.address.getPort()});
    try o.expect("h1  -");
    // A body that is read once is still there for TCP.
    var source: Io.Reader = .fixed("body");
    try o.expectWith(.post, "localhost", .{ .body_stream = .{ .reader = &source } }, "h1 body -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    for (0..3) |_| try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(0, o.h3.stats().connections_opened);
}

test "nobody listens at the port a server names for HTTP/3: the request goes over TCP without waiting" {
    // An hour would pass before TCP is tried for silence: it is what the network reports that sends the request there.
    var patient_h3 = ch.plain;
    patient_h3.discovery.fallback_ms = 3_600_000;
    patient_h3.discovery.race_ms = 0;
    patient_h3.connections.handshake_ms = 3_600_000;
    var o: Origin = undefined;
    try o.init(patient_h3, .{}, .{});
    defer o.deinit();
    const closed = blk: {
        var s = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
        defer s.close(io);
        break :blk s.address.getPort();
    };
    o.says("h3=\":{d}\"", .{closed});
    try o.expect("h1  -");
    for (0..3) |_| try o.expect("h1  -");
    try testing.expectEqual(0, o.h3.stats().connections_opened);
}

test "a connection that comes late is used from then on" {
    var o: Origin = undefined;
    try o.init(hasty, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "200", "late, but there");
        }
    }.on);
    defer s.deinit();
    s.frozen.store(true, .release);
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    s.frozen.store(false, .release);
    try h.wait(&o, struct {
        fn f(x: *Origin) bool {
            return x.h3.stats().connections_opened == 1;
        }
    }.f);
    // The word that it works comes right behind that count.
    try h.wait(&o, struct {
        fn f(x: *Origin) bool {
            return x.h3.known.get("localhost", x.server.boundAddress().getPort(), 0) != null;
        }
    }.f);
    try o.expect("late, but there");
}

test "a request that HTTP/3 cannot carry goes over TCP, and is no word against the server" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    const port = s.address().getPort();
    o.h3.learn(try .parse(o.url("localhost")), blk: {
        o.says("h3=\":{d}\"", .{port});
        break :blk o.alt;
    });
    var buf: [64]u8 = undefined;
    const over_h3 = o.overH3(&buf, port);
    try o.expect(over_h3);
    // More than the server's SETTINGS allow.
    const long: [20_000]u8 = @splat('x');
    if (o.http.request(.get, o.url("localhost"), .{ .headers = &.{.{ .name = "x-long", .value = &long }} })) |got| {
        var res = got;
        defer res.deinit();
        try testing.expect(res.proto() != .http3);
    } else |_| {}
    try testing.expectEqual(1, s.stats().requests);
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try o.expect(over_h3);
    try testing.expectEqual(1, o.h3.stats().connections_opened);
}

/// Takes a WebSocket and says over what it came; else as `Origin.answer`.
fn tunnel(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    if (!std.mem.eql(u8, req.path, "/tunnel")) return Origin.answer(req, rw);
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    try up.writer.print("{t} ", .{req.protocol});
    try up.writer.flush();
    while (true) {
        _ = up.reader.stream(up.writer, .unlimited) catch return;
        try up.writer.flush();
    }
}

test "a WebSocket goes over HTTP/3 to a server that takes it there, and over HTTP/1.1 to one that does not" {
    for ([_]bool{ true, false }) |takes| {
        var o: Origin = undefined;
        try o.init(patient, .{ .http2 = .alpn() }, .{});
        defer o.deinit();
        o.server.options.handler = tunnel;
        var s: serve.Server = undefined;
        var options = h.plain(tunnel, &o);
        options.http.websocket = takes;
        try h.begin(&s, gpa, options);
        defer s.deinit();
        const port = s.address().getPort();
        o.says("h3=\":{d}\"", .{port});
        o.h3.learn(try .parse(o.url("localhost")), o.alt);
        var url_buf: [96]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://localhost:{d}/tunnel", .{o.server.boundAddress().getPort()});
        for (0..2) |_| {
            var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
            defer res.deinit();
            try testing.expectEqual(@as(u16, if (takes) 200 else 101), res.status);
            var up = res.upgraded().?;
            try testing.expectEqualStrings(if (takes) "h3 " else "h1 ", try up.reader().take(3));
            try up.writer().writeAll("octets");
            try up.flush();
            try testing.expectEqualStrings("octets", try up.reader().take(6));
            if (takes) try testing.expect(up.finish(10_000));
        }
        // It is no word against the server.
        var buf: [64]u8 = undefined;
        try o.expect(o.overH3(&buf, port));
        try testing.expectEqual(1, o.h3.stats().connections_opened);
    }
}

fn chat(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const name = req.connect_protocol orelse return Origin.answer(req, rw);
    try rw.upgrade(name);
    const up = req.upgraded(rw).?;
    try up.writer.print("{s} ", .{name});
    try up.writer.flush();
    while (true) {
        _ = up.reader.stream(up.writer, .unlimited) catch return;
        try up.writer.flush();
    }
}

test "extended CONNECT of a protocol the server named: the handler sees it, one not named gets 501" {
    var o: Origin = undefined;
    try o.init(patient, .{ .http2 = .alpn() }, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    var options = h.plain(chat, &o);
    options.http.connect_protocols = &.{ "connect-udp", "Chat" };
    try h.begin(&s, gpa, options);
    defer s.deinit();
    const port = s.address().getPort();
    o.says("h3=\":{d}\"", .{port});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    var url_buf: [96]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
    {
        var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        var up = res.upgraded().?;
        try testing.expectEqualStrings("chat ", try up.reader().take(5));
        try up.writer().writeAll("octets");
        try up.flush();
        try testing.expectEqualStrings("octets", try up.reader().take(6));
        try testing.expect(up.finish(10_000));
    }
    for ([_][]const u8{ "other", "websocket" }) |name| {
        var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = name } });
        defer res.deinit();
        try testing.expectEqual(501, res.status);
    }
    try testing.expectEqual(1, o.h3.stats().connections_opened);
}

test "an alternative that cannot show to be the origin gets no request" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    // It is "localhost" and can prove that. That is not what counts for who asks for 127.0.0.1.
    o.says("h3=\"localhost:{d}\"", .{s.address().getPort()});
    try o.expectWith(.get, "127.0.0.1", .{}, "h1  -");
    try o.expectWith(.get, "127.0.0.1", .{}, "h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(0, s.stats().requests);
    try testing.expectEqual(0, o.h3.stats().connections_opened);
}

/// `ch.v4`, with a count of the names that are looked up.
pub const Watched = struct {
    vtable: Io.VTable,
    pub var asked: std.atomic.Value(u32) = .init(0);
    /// Of those, the ones that were canceled while they waited for `open`.
    pub var canceled: std.atomic.Value(u32) = .init(0);
    /// Lookups wait while it is false.
    pub var open: std.atomic.Value(bool) = .init(true);
    var real: *const Io.VTable = undefined;

    pub fn init(w: *Watched) Io {
        real = ch.v4().vtable;
        w.vtable = real.*;
        w.vtable.netLookup = lookup;
        asked.store(0, .release);
        canceled.store(0, .release);
        open.store(true, .release);
        return .{ .userdata = io.userdata, .vtable = &w.vtable };
    }

    fn lookup(ctx: ?*anyopaque, name: Io.net.HostName, results: *Io.Queue(Io.net.HostName.LookupResult), o: Io.net.HostName.LookupOptions) Io.net.HostName.LookupError!void {
        _ = asked.fetchAdd(1, .acq_rel);
        while (!open.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch |err| {
            _ = canceled.fetchAdd(1, .acq_rel);
            results.close(io);
            return err;
        };
        return real.netLookup(ctx, name, results, o);
    }
};

test "the filter of destinations has a word about the alternative, before its name is looked up" {
    const Filter = struct {
        refuse: bool,
        asked: u32 = 0,
        host: [32]u8 = undefined,
        len: usize = 0,
        port: u16 = 0,

        fn allow(ctx: ?*anyopaque, from: http.Url, to: http.Url) bool {
            const f: *@This() = @ptrCast(@alignCast(ctx.?));
            if (from.port == to.port) return true;
            f.asked += 1;
            f.port = to.port;
            f.len = to.host.len;
            @memcpy(f.host[0..f.len], to.host);
            return !f.refuse;
        }
    };
    var watched: Watched = undefined;
    Origin.options_io = watched.init();
    defer Origin.options_io = null;
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    const port = s.address().getPort();
    o.says("h3=\"localhost:{d}\"", .{port});
    var no: Filter = .{ .refuse = true };
    const options: http.Client.RequestOptions = .{ .redirect_filter = .{ .ctx = &no, .allow = Filter.allow } };
    for (0..3) |_| try o.expectWith(.get, "localhost", options, "h1  -");
    try testing.expectEqual(2, no.asked);
    try testing.expectEqualStrings("localhost", no.host[0..no.len]);
    try testing.expectEqual(port, no.port);
    // Not a trace of it: no question for the name, no connection. It is a no of this caller, not a failure.
    try testing.expectEqual(0, Watched.asked.load(.acquire));
    try testing.expectEqual(0, o.h3.stats().fallbacks);
    try testing.expectEqual(0, s.stats().connections_opened);

    var yes: Filter = .{ .refuse = false };
    var buf: [64]u8 = undefined;
    try o.expectWith(.get, "localhost", .{ .redirect_filter = .{ .ctx = &yes, .allow = Filter.allow } }, o.overH3(&buf, port));
    try testing.expectEqual(1, Watched.asked.load(.acquire));
}

test "421 from the alternative: the origin is asked if the body can be sent again, and its offer is left alone for a while" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "421", "not me");
        }
    }.on);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    try o.expectWith(.post, "localhost", .{ .body = "again" }, "h1 again -");
    try testing.expectEqual(1, s.requests.load(.acquire));
    // The answers over TCP name it anew each time, and it is not asked: a body that can be sent once gets there.
    for (0..2) |_| {
        var source: Io.Reader = .fixed("once");
        try o.expectWith(.post, "localhost", .{ .body_stream = .{ .reader = &source } }, "h1 once -");
    }
    try testing.expectEqual(1, s.requests.load(.acquire));
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    // It is remembered nevertheless, for when that time is over.
    try testing.expectEqual(1, o.h3.known.count());
}

test "the Alt-Svc of a 421 is not heard, over TCP or HTTP/3" {
    const Misdirected = struct {
        fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            rw.setStatus(421);
            return Origin.answer(req, rw);
        }

        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.h3.sendHead(&p.carrier, id, &.{ .{ .name = ":status", .value = "421" }, .{ .name = "alt-svc", .value = "h3=\":1\"" } }, true, 0) catch unreachable;
        }
    };
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(Misdirected.on);
    defer s.deinit();
    const port = o.server.boundAddress().getPort();
    o.server.options.handler = Misdirected.handler;
    o.says("h3=\":{d}\"", .{s.port()});
    for (0..2) |_| try o.expect("h1  -");
    try testing.expectEqual(null, o.h3.known.get("localhost", port, 0));
    // The body is gone, so the caller gets the 421 of the alternative.
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    var source: Io.Reader = .fixed("once");
    try o.expectWith(.post, "localhost", .{ .body_stream = .{ .reader = &source } }, "");
    try testing.expectEqual(1, s.requests.load(.acquire));
    try testing.expectEqual(null, o.h3.known.get("localhost", port, 0));
}

test "an alternative whose connections take nothing: three of them, then TCP, and it is not tried again" {
    for ([_]Script.Ending{ .goaway, .close }) |ending| {
        var o: Origin = undefined;
        try o.init(patient, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
        defer o.deinit();
        var s: Script = undefined;
        try s.init(overH3);
        defer s.deinit();
        s.spoil(std.math.maxInt(u32), ending);
        o.says("h3=\"127.0.0.1:{d}\"", .{s.port()});
        for (0..3) |_| try o.expect("h1  -");
        try testing.expectEqual(3, o.h3.stats().connections_opened);
        try testing.expectEqual(1, o.h3.stats().fallbacks);
    }
}

test "the clocks of a new connection hold again when the one a request waited behind has gone" {
    var options = hasty;
    options.connections.idle_ms = 60;
    options.connections.handshake_ms = 3_600_000;
    var o: Origin = undefined;
    // Long enough for the first connection, on a slow machine too.
    options.discovery.fallback_ms = 2_000;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
    defer o.deinit();
    var s: Script = undefined;
    try s.init(overH3);
    defer s.deinit();
    s.spoil(1, .freeze);
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    // Nobody answers the second one.
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().connections_opened);
    try testing.expectEqual(1, o.h3.stats().fallbacks);
}

test "an alternative that does not begin with a request, twice: TCP, and it is not tried again" {
    for ([_]bool{ true, false }) |repeatable| {
        var o: Origin = undefined;
        try o.init(patient, .{}, .{});
        defer o.deinit();
        var s: Script = undefined;
        try s.init(struct {
            fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
                p.reset(id, code.request_rejected);
            }
        }.on);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.port()});
        try o.expect("h1  -");
        if (repeatable) {
            try o.expectWith(.post, "localhost", .{ .body = "body" }, "h1 body -");
        } else {
            // What was read of it is gone.
            var source: Io.Reader = .fixed("once");
            try testing.expectError(error.StreamReset, o.http.request(.post, o.url("localhost"), .{ .body_stream = .{ .reader = &source } }));
        }
        const asked: u32 = if (repeatable) 2 else 1;
        try testing.expectEqual(asked, s.requests.load(.acquire));
        try o.expect("h1  -");
        try testing.expectEqual(asked, s.requests.load(.acquire));
    }
}

test "an alternative that breaks off without ever having answered is left alone; one that has answered is not" {
    for ([_]u32{ 0, 1 }) |answers| {
        const S = struct {
            var good: u32 = 0;
            fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
                if (n < good) return p.say(id, "200", "over h3");
                p.h3.close(&p.carrier, code.internal_error);
            }
        };
        S.good = answers;
        var o: Origin = undefined;
        try o.init(patient, .{}, .{});
        defer o.deinit();
        var s: Script = undefined;
        try s.init(S.on);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.port()});
        try o.expect("h1  -");
        for (0..answers) |_| try o.expect("over h3");
        try testing.expectError(error.ConnectionClosed, o.http.request(.post, o.url("localhost"), .{ .body = "once" }));
        // It may have been carried out, and a POST is not sent again; what comes next is.
        try testing.expectEqual(answers == 0, o.h3.known.get("localhost", o.server.boundAddress().getPort(), 0) == null);
        if (answers == 0) try o.expect("h1  -");
        try testing.expectEqual(answers + 1, s.requests.load(.acquire));
        try testing.expectEqual(0, o.h3.stats().repeated);
    }
}

test "a request that may be made twice is made again when its connection breaks off: over HTTP/3 if that had answered, else over TCP" {
    const S = struct {
        var breaks: []const bool = &.{};
        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n < breaks.len and breaks[n]) return p.h3.close(&p.carrier, code.internal_error);
            p.say(id, "200", "over h3");
        }
    };
    const key: []const http.Header = &.{.{ .name = "Idempotency-Key", .value = "7" }};
    {
        S.breaks = &.{ false, true, false, true, false, true, true };
        var o: Origin = undefined;
        try o.init(patient, .{}, .{});
        defer o.deinit();
        var s: Script = undefined;
        try s.init(S.on);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.port()});
        try o.expect("h1  -");
        try o.expect("over h3");
        // The second connection answers what the first one took and left.
        try o.expect("over h3");
        try testing.expectEqual(3, s.requests.load(.acquire));
        try testing.expectEqual(1, o.h3.stats().repeated);
        // A POST is such a request when its caller says so, with a body that can be sent once more.
        try o.expectWith(.post, "localhost", .{ .body = "twice", .headers = key }, "over h3");
        try testing.expectEqual(5, s.requests.load(.acquire));
        try testing.expectEqual(2, o.h3.stats().repeated);
        try testing.expectEqual(0, o.h3.stats().fallbacks);
        // Once, and over a connection that has answered nobody not at all: the other way is there for that.
        try o.expect("h1  -");
        try testing.expectEqual(7, s.requests.load(.acquire));
        try testing.expectEqual(3, o.h3.stats().repeated);
        try testing.expectEqual(1, o.h3.stats().fallbacks);
        try testing.expectEqual(null, o.h3.known.get("localhost", o.server.boundAddress().getPort(), 0));
    }
    {
        S.breaks = &.{ true, true };
        var o: Origin = undefined;
        try o.init(patient, .{}, .{});
        defer o.deinit();
        var s: Script = undefined;
        try s.init(S.on);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.port()});
        try o.expect("h1  -");
        // An alternative that has never answered: the request is made again over TCP at once, and HTTP/3 is left alone.
        try o.expect("h1  -");
        try testing.expectEqual(1, s.requests.load(.acquire));
        try testing.expectEqual(0, o.h3.stats().repeated);
        try testing.expectEqual(1, o.h3.stats().fallbacks);
        // A body that can be read once is not sent twice, whatever its method says.
        o.h3.known.works("localhost", o.server.boundAddress().getPort(), "localhost", s.port(), .failed);
        var source: Io.Reader = .fixed("once");
        try testing.expectError(error.ConnectionClosed, o.http.request(.put, o.url("localhost"), .{ .body_stream = .{ .reader = &source } }));
        try testing.expectEqual(1, o.h3.stats().fallbacks);
    }
}

test "a request that may be made twice, and whose second connection breaks off too, goes over TCP though both had answered" {
    var options = patient;
    options.connections.more_after_ms = 200;
    options.discovery.full_ms = 10_000;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            switch (n) {
                0 => p.head(id, "200", false),
                1 => p.say(id, "200", "over h3"),
                else => p.h3.close(&p.carrier, code.internal_error),
            }
        }
    }.on);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 1;
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    // Two connections: the first has a request that stays, so the next one is answered on another beside it.
    {
        var held = try o.http.request(.get, o.url("localhost"), .{});
        defer held.deinit();
        try testing.expectEqual(.http3, held.proto());
        try o.expect("over h3");
        try testing.expectEqual(1, o.h3.stats().connections_beside);
    }
    try o.expect("h1  -");
    try testing.expectEqual(4, s.requests.load(.acquire));
    try testing.expectEqual(1, o.h3.stats().repeated);
    try testing.expectEqual(1, o.h3.stats().fallbacks);
}

test "an alternative that breaks off at every request: after three connections, whoever was not sent goes over TCP" {
    var o: Origin = undefined;
    var options = patient;
    // Each connection has one request and ends with it: none is to come beside it on a machine that is slow.
    options.connections.per_server = 1;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
    defer o.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, _: transport.StreamId, _: u32) void {
            p.h3.close(&p.carrier, code.internal_error);
        }
    }.on);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 1;
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    var hold: ch.Hold = undefined;
    try hold.begin(&o.h3);
    const Caller = struct {
        o: *Origin,
        over_tcp: http.Client.Error!bool = error.ConnectFailed,

        fn run(c: *@This(), url: []const u8) void {
            c.over_tcp = c.ask(url);
        }

        /// A request that is not made twice: one that is would go over TCP when its connection breaks off.
        fn ask(c: *@This(), url: []const u8) http.Client.Error!bool {
            var res = try c.o.http.request(.post, url, .{ .body = "once" });
            defer res.deinit();
            return res.proto() != .http3;
        }
    };
    var callers: [6]Caller = @splat(.{ .o = &o });
    var threads: [6]std.Thread = undefined;
    const url = o.url("localhost");
    for (&threads, &callers) |*t, *c| t.* = try std.Thread.spawn(.{}, Caller.run, .{ c, url });
    try h.wait(&o, struct {
        fn f(x: *Origin) bool {
            return x.h3.stats().waiting == 6;
        }
    }.f);
    try hold.release();
    for (threads) |t| t.join();
    var failed: u32 = 0;
    for (callers) |c| if (c.over_tcp) |yes| {
        try testing.expect(yes);
    } else |err| {
        try testing.expectEqual(error.ConnectionClosed, err);
        failed += 1;
    };
    try testing.expectEqual(3, failed);
    try testing.expectEqual(3, o.h3.stats().connections_opened);
    // The handshakes that came after the first failure have not made it good again.
    try testing.expectEqual(null, o.h3.known.get("localhost", o.server.boundAddress().getPort(), 0));
}

test "at the limit of connections a request goes over TCP in its time, and that is no word against the alternative" {
    var options = hasty;
    options.connections.max = 1;
    var o: Origin = undefined;
    // The clock of falling back starts with the first try, so the limit has to be reached by a request that is not hasty.
    options.discovery.fallback_ms = 20_000;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
    defer o.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.head(id, "200", false);
        }
    }.on);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.port()});
    try o.expect("h1  -");
    var held = try o.http.request(.get, o.url("localhost"), .{});
    defer held.deinit();
    try testing.expectEqual(.http3, held.proto());
    o.h3.options.discovery.fallback_ms = 30;
    o.h3.learn(try .parse(o.url("127.0.0.1")), o.alt);
    try o.expectWith(.get, "127.0.0.1", .{}, "h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expect(o.h3.known.get("127.0.0.1", o.server.boundAddress().getPort(), 0) != null);
}

test "proxies: what goes through one goes over TCP, and never past it" {
    var o: Origin = undefined;
    try o.init(patient, .{ .proxy = .{ .https = "http://127.0.0.1:1", .no_proxy = "direct.localhost" } }, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    var buf: [32]u8 = undefined;
    o.h3.learn(try .parse(o.url("www.localhost")), try std.mem.print(&buf, "h3=\":{d}\"", .{s.address().getPort()}));
    // Nobody is at the proxy, and that is what the request finds.
    try testing.expectError(error.ConnectFailed, o.http.request(.get, o.url("www.localhost"), .{}));
    try testing.expectEqual(0, s.stats().connections_opened);
    // One of the outer client that the inner one does not know of.
    o.http.options.proxy = .{ .https = "http://127.0.0.1:1" };
    try testing.expectError(error.BadProxy, o.http.request(.get, o.url("direct.localhost"), .{}));
}

test "a client over TCP that would go in circles, or keep cookies of its own, is refused" {
    var tcp: http.Client = .init(io, gpa, .{});
    defer tcp.deinit();
    var h3: client.Client = undefined;
    tcp.options.round_tripper = .{ .round_trip = undefined };
    try testing.expectError(error.InvalidOptions, h3.init(gpa, io, .{ .mode = .{ .discover = &tcp } }));
    tcp.options.round_tripper = null;
    tcp.options.cookie_jar = .{ .ctx = undefined, .write_cookies = undefined, .store = undefined };
    try testing.expectError(error.InvalidOptions, h3.init(gpa, io, .{ .mode = .{ .discover = &tcp } }));
    tcp.options.cookie_jar = null;
}

/// A request with `RequestOptions.addresses`, over the connections of `o`, and what came of it.
fn pinned(o: *Origin, to: []const Io.net.IpAddress, want: []const u8) !void {
    return o.expectWith(.get, "localhost", .{ .addresses = to }, want);
}

const here: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
/// Loopback, too, and none of the servers listens there.
const nobody: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } };

test "addresses the caller gives: no lookup, connections of their own, and none of them for who gives others or none" {
    var watched: Watched = undefined;
    Origin.options_io = watched.init();
    defer Origin.options_io = null;
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    // At the port of the origin: only an offer of its own place counts for them.
    var options = h.plain(Origin.answer, null);
    options.address = .{ .ip4 = .loopback(o.server.boundAddress().getPort()) };
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, options);
    defer s.deinit();
    const port = s.address().getPort();
    o.says("h3=\":{d}\"", .{port});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);

    const opened = struct {
        fn f(x: *Origin, n: u64, asked: u32) !void {
            try testing.expectEqual(n, x.h3.stats().connections_opened);
            try testing.expectEqual(asked, Watched.asked.load(.acquire));
        }
    }.f;
    try o.expect("h3  -");
    try opened(&o, 1, 1);
    // The one that is there was made by a lookup.
    try pinned(&o, &.{here}, "h3  -");
    try opened(&o, 2, 1);
    // The same list again, its port written out; and without a list the first connection.
    try pinned(&o, &.{.{ .ip4 = .loopback(port) }}, "h3  -");
    try o.expect("h3  -");
    try opened(&o, 2, 1);
    // Another list, in both orders.
    try pinned(&o, &.{ here, nobody }, "h3  -");
    try pinned(&o, &.{ nobody, here }, "h3  -");
    try opened(&o, 3, 1);
    // Where nobody is nobody answers, whatever connections there are.
    const before = s.stats().requests;
    o.h3.options.discovery.fallback_ms = 30;
    if (o.http.request(.get, o.url("localhost"), .{ .addresses = &.{nobody} })) |got| {
        var res = got;
        res.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.ConnectFailed, err);
    try testing.expectEqual(before, s.stats().requests);
    try opened(&o, 3, 1);
    try testing.expectEqual(1, o.h3.stats().fallbacks);
}

test "the other way round: a connection made to given addresses serves nobody who gives none" {
    var r: ch.Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    for ([_]bool{ true, false, true, false }, [_]u64{ 1, 2, 2, 2 }) |gives, opened| {
        var res = try r.http.request(.get, r.url("/hello"), .{ .addresses = if (gives) &.{here} else &.{} });
        defer res.deinit();
        try testing.expectEqual(.http3, res.proto());
        try testing.expectEqual(opened, r.h3.stats().connections_opened);
    }
}

test "addresses the caller gives: no offer leads elsewhere, and TCP goes there, too" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    const port = s.address().getPort();
    // Not by chance the origin's own place.
    if (port == o.server.boundAddress().getPort()) return;
    o.says("h3=\":{d}\"", .{port});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    try pinned(&o, &.{here}, "h1  -");
    // Nor if the list has that very place: what is meant is the origin.
    try pinned(&o, &.{ here, .{ .ip4 = .loopback(port) } }, "h1  -");
    try testing.expectError(error.ConnectFailed, o.http.request(.get, o.url("localhost"), .{ .addresses = &.{nobody} }));
    try testing.expectEqual(0, s.stats().connections_opened);
    var buf: [64]u8 = undefined;
    try o.expect(o.overH3(&buf, port));
    // Through a proxy they have no meaning, and are not dropped without a word.
    o.tcp.options.proxy = .{ .https = "http://127.0.0.1:1" };
    try testing.expectError(error.InvalidOptions, o.http.request(.get, o.url("www.localhost"), .{ .addresses = &.{here} }));
}

/// An origin whose HTTP/3 is at its own place, where addresses of the caller count.
fn own(o: *Origin, s: *serve.Server) !void {
    var options = h.plain(Origin.answer, null);
    options.address = .{ .ip4 = .loopback(o.server.boundAddress().getPort()) };
    try h.begin(s, gpa, options);
    errdefer s.deinit();
    o.says("h3=\":{d}\"", .{s.address().getPort()});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
}

test "addresses the caller gives where nobody has HTTP/3: a mark for that list, and not for the others" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try own(&o, &s);
    defer s.deinit();
    try o.expect("h3  -");
    // Neither over UDP nor over TCP. The second time UDP is not tried again.
    o.h3.options.discovery.fallback_ms = 30;
    for (0..2) |_| try testing.expectError(error.ConnectFailed, o.http.request(.get, o.url("localhost"), .{ .addresses = &.{nobody} }));
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    o.h3.options.discovery.fallback_ms = 20_000;
    try o.expect("h3  -");
    try pinned(&o, &.{here}, "h3  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
}

test "a mark of the looked-up addresses says nothing about those the caller gives, and is not lifted by them" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    try own(&o, &s);
    defer s.deinit();
    const port = s.address().getPort();
    o.h3.known.broke("localhost", port, "localhost", port, .late, @import("alt_svc.zig").nanoseconds(io));
    try o.expect("h1  -");
    try pinned(&o, &.{here}, "h3  -");
    // The word that it is up comes before the answer.
    try o.expect("h1  -");
    try testing.expectEqual(0, o.h3.stats().fallbacks);
}

test "421 from an address the caller gave: that list goes over TCP, the others go on" {
    var o: Origin = undefined;
    try o.init(patient, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.initAt(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n == 0) p.say(id, "421", "not me") else p.say(id, "200", "over h3");
        }
    }.on, h.server_tls, o.server.boundAddress().getPort());
    defer s.deinit();
    o.h3.learn(try .parse(o.url("localhost")), blk: {
        o.says("h3=\":{d}\"", .{s.port()});
        break :blk o.alt;
    });
    // The answers over TCP do not say it anew.
    o.alt = "";
    try pinned(&o, &.{here}, "h1  -");
    try o.expect("over h3");
    try pinned(&o, &.{here}, "h1  -");
    try testing.expectEqual(2, s.requests.load(.acquire));
}
