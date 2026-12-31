// SPDX-License-Identifier: MIT

//! `Client` with two ways to an origin, over loopback: TCP made ready beside a connection of HTTP/3 that takes its time
//! (`Discovery.race_ms`), a connection that has no stream for a request (`full_ms`), and what TCP is told about where
//! the origin is.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const transport = @import("transport.zig");
const client = @import("client.zig");
const h = @import("serve_harness.zig");
const ch = @import("client_harness.zig");
const find = @import("client_find_test.zig");
const Origin = find.Origin;
const Watched = find.Watched;
const Script = ch.Script;

const io = testing.io;
const gpa = testing.allocator;
const Io = std.Io;

const loopback: Io.net.IpAddress = .{ .ip4 = .loopback(0) };

/// The lookups of both clients are counted.
fn watchBoth(w: *Watched) void {
    Origin.options_io = w.init();
    Origin.tcp_io = Origin.options_io;
}

fn unwatch() void {
    Origin.options_io = null;
    Origin.tcp_io = null;
}

/// Says that `url` has HTTP/3 at `port`, as its `Alt-Svc` would.
fn learnPort(o: *Origin, url: []const u8, port: u16) !void {
    var buf: [32]u8 = undefined;
    o.h3.learn(try .parse(url), try std.mem.print(&buf, "h3=\":{d}\"", .{port}));
}

fn since(began: Io.Timestamp) i64 {
    return began.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
}

/// One request on a thread of its own.
const Caller = struct {
    o: *Origin,
    url: []const u8,
    thread: std.Thread = undefined,
    done: std.atomic.Value(bool) = .init(false),
    got: http.Client.Error!http.Client.Proto = error.ConnectFailed,

    fn start(c: *Caller) !void {
        c.thread = try std.Thread.spawn(.{}, run, .{c});
    }

    fn run(c: *Caller) void {
        c.got = c.ask();
        c.done.store(true, .release);
    }

    fn ask(c: *Caller) http.Client.Error!http.Client.Proto {
        var res = try c.o.http.request(.get, c.url, .{});
        defer res.deinit();
        return res.proto();
    }
};

test "race: nobody answers over UDP, and the request is over TCP without the time to fall back having passed" {
    var watched: Watched = undefined;
    watchBoth(&watched);
    defer unwatch();
    var options = find.patient;
    // An hour would pass before HTTP/3 is given up, and the request has twenty seconds: only TCP that stands ends its wait.
    options.discovery.fallback_ms = 3_600_000;
    options.discovery.race_ms = 20;
    var o: Origin = undefined;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
    defer o.deinit();
    var deaf = try loopback.bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    try learnPort(&o, o.url("localhost"), deaf.address.getPort());
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(0, o.h3.stats().connections_opened);
    // The connection that was made ready is the one the request took, and it was made where HTTP/3 had looked.
    try testing.expectEqual(1, o.tcp.poolIdleCount());
    try testing.expectEqual(1, Watched.asked.load(.acquire));
    // As after the time to fall back: the next ones do not try again.
    for (0..2) |_| try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(1, o.tcp.poolIdleCount());
}

test "race: HTTP/3 stands first, the answer comes from there, and what TCP had begun is given up" {
    var s: Script = undefined;
    try s.init(find.overH3);
    defer s.deinit();
    s.frozen.store(true, .release);
    // Over TCP somebody takes the connection and says nothing, so the handshake of TLS never ends.
    var listener = try loopback.listen(io, .{});
    defer listener.deinit(io);
    var options = find.patient;
    options.discovery.race_ms = 300;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/", .{listener.socket.address.getPort()});
    try learnPort(&o, url, s.port());
    const began = Io.Clock.awake.now(io);
    var caller: Caller = .{ .o = &o, .url = url };
    try caller.start();
    // TCP has begun beside, and not before HTTP/3 had its head start.
    const begun = listener.accept(io) catch |err| {
        s.frozen.store(false, .release);
        caller.thread.join();
        return err;
    };
    defer begun.close(io);
    const head_start = since(began);
    s.frozen.store(false, .release);
    caller.thread.join();
    try testing.expectEqual(.http3, try caller.got);
    try testing.expect(head_start >= 300);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
    // Its end: the hello of TLS, and then nothing more.
    var buf: [512]u8 = undefined;
    var reader = begun.reader(io, &buf);
    try testing.expect(try reader.interface.discardRemaining() != 0);
    try testing.expectEqual(0, o.tcp.poolIdleCount());
}

test "race: a way over TCP that does not stand does not end the wait for HTTP/3" {
    var s: Script = undefined;
    try s.init(find.overH3);
    defer s.deinit();
    s.frozen.store(true, .release);
    const closed = blk: {
        var l = try loopback.listen(io, .{});
        defer l.deinit(io);
        break :blk l.socket.address.getPort();
    };
    var options = find.patient;
    options.discovery.race_ms = 1;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/", .{closed});
    try learnPort(&o, url, s.port());
    var caller: Caller = .{ .o = &o, .url = url };
    try caller.start();
    // Time for TCP to be refused. If that takes longer, the test says less, and nothing wrong.
    io.sleep(.fromMilliseconds(60), .awake) catch {};
    try testing.expect(!caller.done.load(.acquire));
    s.frozen.store(false, .release);
    caller.thread.join();
    try testing.expectEqual(.http3, try caller.got);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
}

test "race: none where nothing may run beside the caller, where TCP has no pool, with addresses given, and when the clocks say so" {
    const Case = struct {
        tcp: http.Client.Options = .{},
        outer: http.Client.Options = .{},
        race_ms: u32 = 1,
        pinned: bool = false,
    };
    const fallback_ms = 500;
    for ([_]Case{
        .{ .outer = .{ .inline_blocking = true } },
        .{ .tcp = .{ .inline_blocking = true } },
        .{ .tcp = .{ .pool = .{ .enabled = false } } },
        .{ .race_ms = 0 },
        .{ .race_ms = fallback_ms },
        .{ .pinned = true },
    }) |case| {
        var options = find.patient;
        options.discovery.fallback_ms = fallback_ms;
        options.discovery.race_ms = case.race_ms;
        var o: Origin = undefined;
        try o.init(options, case.tcp, case.outer);
        defer o.deinit();
        // Addresses that are given take only an offer of the origin's own place: the number of its port over TCP.
        const at: Io.net.IpAddress = .{ .ip4 = .loopback(if (case.pinned) o.server.boundAddress().getPort() else 0) };
        var deaf = at.bind(io, .{ .mode = .dgram }) catch |err| {
            if (case.pinned and err == error.AddressInUse) continue;
            return err;
        };
        defer deaf.close(io);
        try learnPort(&o, o.url("localhost"), deaf.address.getPort());
        const began = Io.Clock.awake.now(io);
        try o.expectWith(.get, "localhost", .{ .addresses = if (case.pinned) &.{loopback} else &.{} }, "h1  -");
        // TCP was not begun before HTTP/3 was given up: over loopback it would have stood long before that.
        try testing.expect(since(began) >= fallback_ms);
        try testing.expectEqual(1, o.h3.stats().fallbacks);
    }
}

fn holdsTheFirst(p: *Script.Peer, id: transport.StreamId, n: u32) void {
    if (n == 0) return p.head(id, "200", false);
    p.say(id, "200", "over h3");
}

test "full: a request behind a connection that has no stream for it goes over TCP after full_ms, and that is no word against HTTP/3" {
    var options = find.patient;
    options.discovery.full_ms = 30;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 1;
    try learnPort(&o, o.url("localhost"), s.port());
    var held = try o.http.request(.get, o.url("localhost"), .{});
    var holding = true;
    defer if (holding) held.deinit();
    try testing.expectEqual(.http3, held.proto());
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(1, o.h3.stats().connections_opened);
    try testing.expect(o.h3.known.get("localhost", o.server.boundAddress().getPort(), 0) != null);
    try testing.expectEqual(1, s.requests.load(.acquire));
    // With a stream there, the next one is on it: the server may take a moment to say that there is one.
    holding = false;
    held.deinit();
    o.h3.options.discovery.full_ms = 0;
    try o.expect("over h3");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(1, o.h3.stats().connections_opened);
}

test "full: with full_ms 0 the request waits for its stream" {
    var o: Origin = undefined;
    try o.init(find.patient, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 1;
    try learnPort(&o, o.url("localhost"), s.port());
    var held = try o.http.request(.get, o.url("localhost"), .{});
    var holding = true;
    defer if (holding) held.deinit();
    var caller: Caller = .{ .o = &o, .url = o.url("localhost") };
    try caller.start();
    defer if (holding) {
        held.deinit();
        holding = false;
        caller.thread.join();
    };
    try h.wait(&o, struct {
        fn f(x: *Origin) bool {
            return x.h3.stats().waiting == 1;
        }
    }.f);
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    try testing.expect(!caller.done.load(.acquire));
    holding = false;
    held.deinit();
    caller.thread.join();
    try testing.expectEqual(.http3, try caller.got);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
}

test "addresses: what HTTP/3 looked up for the origin's own name is where TCP goes, at the port of the URL" {
    var watched: Watched = undefined;
    watchBoth(&watched);
    defer unwatch();
    var options = find.patient;
    options.discovery.fallback_ms = 30;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var deaf = try loopback.bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    // Another port than the origin's: the addresses were looked up for that one.
    try learnPort(&o, o.url("localhost"), deaf.address.getPort());
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(1, Watched.asked.load(.acquire));
}

test "addresses: those of an alternative with another name are not the origin's, and TCP looks up for itself" {
    var watched: Watched = undefined;
    watchBoth(&watched);
    defer unwatch();
    var options = find.patient;
    options.discovery.fallback_ms = 30;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var deaf = try loopback.bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    var buf: [48]u8 = undefined;
    o.h3.learn(try .parse(o.url("www.localhost")), try std.mem.print(&buf, "h3=\"localhost:{d}\"", .{deaf.address.getPort()}));
    try o.expectWith(.get, "www.localhost", .{}, "h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    // One for the alternative's name, one for the origin's.
    try testing.expectEqual(2, Watched.asked.load(.acquire));
}
