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
    // An hour would pass before HTTP/3 is given up, and the request has five seconds, fewer than a handshake of
    // QUIC that nobody answers lasts: only TCP that stands, and says so, ends its wait.
    options.discovery.fallback_ms = 3_600_000;
    options.discovery.race_ms = 20;
    var o: Origin = undefined;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 5_000 });
    defer o.deinit();
    var deaf = try loopback.bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    const port = o.server.boundAddress().getPort();
    try learnPort(&o, o.url("localhost"), deaf.address.getPort());
    try o.expect("h1  -");
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(0, o.h3.stats().connections_opened);
    // The alternative is left alone as one that was late, which a connection that comes up after all would lift.
    const alt_svc = @import("alt_svc.zig");
    try testing.expect(o.h3.known.look("localhost", port, alt_svc.nanoseconds(io)).what == .no);
    o.h3.known.works("localhost", port, "localhost", deaf.address.getPort(), .late);
    try testing.expect(o.h3.known.look("localhost", port, alt_svc.nanoseconds(io)).what == .yes);
    o.h3.known.broke("localhost", port, "localhost", deaf.address.getPort(), .late, alt_svc.nanoseconds(io));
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
    // (Its hello first: on a busy machine it is given up before it has sent one.)
    var buf: [512]u8 = undefined;
    var reader = begun.reader(io, &buf);
    const hello = reader.interface.peekGreedy(1);
    s.frozen.store(false, .release);
    caller.thread.join();
    _ = try hello;
    try testing.expectEqual(.http3, try caller.got);
    try testing.expect(head_start >= 300);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
    // Its end: the hello of TLS, and then nothing more.
    _ = try reader.interface.discardRemaining();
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
    options.discovery.full_ms = 300;
    // One more connection would be due long after that.
    options.connections.more_after_ms = 60_000;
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

test "full: a request behind a connection that has no stream for it has one more connection made beside it, and is answered there and not over TCP" {
    var options = find.patient;
    // Over TCP only if no second connection came.
    options.discovery.full_ms = 10_000;
    options.connections.more_after_ms = 30;
    try testing.expectEqual(2, options.connections.per_server);
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 1;
    try learnPort(&o, o.url("localhost"), s.port());
    var held = try o.http.request(.get, o.url("localhost"), .{});
    defer held.deinit();
    try testing.expectEqual(.http3, held.proto());
    const began = Io.Clock.awake.now(io);
    try o.expect("over h3");
    try testing.expect(since(began) >= 30);
    const stats = o.h3.stats();
    try testing.expectEqual(0, stats.fallbacks);
    try testing.expectEqual(2, stats.connections_opened);
    try testing.expectEqual(1, stats.connections_beside);
    try testing.expectEqual(2, stats.connections);
    // Two are as many as there may be: the next one has the stream of the second when the server gives it again.
    try o.expect("over h3");
    try testing.expectEqual(2, o.h3.stats().connections_opened);
    try testing.expectEqual(3, s.requests.load(.acquire));
}

test "race: to a server that was visited, TCP is begun after a time taken from the round trip its connection measured, not after race_ms" {
    var s: Script = undefined;
    try s.init(find.overH3);
    defer s.deinit();
    var deaf: Deaf = undefined;
    try deaf.start();
    defer deaf.stop();
    var options = find.patient;
    // Long after the request has ended: only a time taken from the path begins TCP inside it.
    options.discovery.race_ms = 60_000;
    options.connections.idle_ms = 50;
    var o: Origin = undefined;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 10_000 });
    defer o.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/", .{deaf.port()});
    try learnPort(&o, url, s.port());
    // The first visit: HTTP/3 stands long before the race, and measures the path.
    {
        var res = try o.http.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(.http3, res.proto());
    }
    try testing.expectEqual(0, deaf.taken.load(.acquire));
    try h.wait(&o, noneLeft);
    var key_buf: [64]u8 = undefined;
    const key = try std.mem.print(&key_buf, "localhost:{d}>localhost:{d}", .{ deaf.port(), s.port() });
    try testing.expect(o.h3.history.roundTrip(key) != null);
    // The second: the server is silent, and over loopback one and a half round trips and 10 ms are soon over.
    s.frozen.store(true, .release);
    var caller: Caller = .{ .o = &o, .url = url };
    try caller.start();
    var joined = false;
    defer if (!joined) {
        s.frozen.store(false, .release);
        caller.thread.join();
    };
    try ch.reached(&deaf.taken, 1);
    s.frozen.store(false, .release);
    caller.thread.join();
    joined = true;
    try testing.expectEqual(.http3, try caller.got);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
}

test "full: with full_ms 0 the request waits for its stream" {
    var options = find.patient;
    options.connections.per_server = 1;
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

test "race: while a connection stands that has no stream for the request, TCP is not begun" {
    var options = find.patient;
    // Long after the connection stands, and before the request gives up.
    options.discovery.race_ms = 1000;
    var o: Origin = undefined;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 1500 });
    defer o.deinit();
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 0;
    try learnPort(&o, o.url("localhost"), s.port());
    try testing.expectError(error.Timeout, o.http.request(.get, o.url("localhost"), .{}));
    try testing.expectEqual(1, o.h3.stats().connections_opened);
    try testing.expectEqual(0, o.h3.stats().fallbacks);
    // Nothing was made ready over TCP.
    try testing.expectEqual(0, o.tcp.poolIdleCount());
    try testing.expectEqual(0, o.tcp.dialCount());
}

/// Over TCP somebody takes every connection and says nothing, so no handshake of TLS ends; `taken` counts them.
const Deaf = struct {
    listener: Io.net.Server,
    thread: std.Thread,
    taken: std.atomic.Value(u32) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),
    held: [8]Io.net.Stream = undefined,

    fn start(d: *Deaf) !void {
        d.* = .{ .listener = try loopback.listen(io, .{}), .thread = undefined };
        errdefer d.listener.deinit(io);
        d.thread = try std.Thread.spawn(.{}, run, .{d});
    }

    fn port(d: *const Deaf) u16 {
        return d.listener.socket.address.getPort();
    }

    fn run(d: *Deaf) void {
        var n: usize = 0;
        defer for (d.held[0..n]) |st| st.close(io);
        while (n < d.held.len) {
            d.held[n] = d.listener.accept(io) catch return;
            n += 1;
            if (d.stopping.load(.acquire)) return;
            _ = d.taken.fetchAdd(1, .release);
        }
    }

    /// The thread is in `accept`: one more connection lets it see that it is over.
    fn stop(d: *Deaf) void {
        d.stopping.store(true, .release);
        const at: Io.net.IpAddress = .{ .ip4 = .loopback(d.port()) };
        if (at.connect(io, .{ .mode = .stream })) |st| st.close(io) else |_| {}
        d.thread.join();
        d.listener.deinit(io);
    }
};

fn noneLeft(x: *Origin) bool {
    return x.h3.stats().connections == 0;
}

test "race: TCP is begun once for a request, also when its connection goes and the next one takes its time" {
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 0;
    s.frozen.store(true, .release);
    var deaf: Deaf = undefined;
    try deaf.start();
    defer deaf.stop();
    var options = find.patient;
    options.discovery.fallback_ms = 3_600_000;
    options.discovery.race_ms = 30;
    options.connections.silence_ms = 400;
    options.connections.keep_alive_ms = 100;
    var o: Origin = undefined;
    try o.init(options, .{}, .{ .connect_timeout_ms = 0, .total_timeout_ms = 2500 });
    defer o.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/", .{deaf.port()});
    try learnPort(&o, url, s.port());
    var caller: Caller = .{ .o = &o, .url = url };
    try caller.start();
    var joined = false;
    defer if (!joined) caller.thread.join();
    // The first connection takes its time, and TCP is begun beside it.
    try ch.reached(&deaf.taken, 1);
    s.frozen.store(false, .release);
    try h.wait(&o, opened(1));
    // It stands, without a stream for the request, and goes; the next one takes its time too, to the request's end.
    s.frozen.store(true, .release);
    try h.wait(&o, noneLeft);
    caller.thread.join();
    joined = true;
    try testing.expectError(error.Timeout, caller.got);
    try testing.expectEqual(1, o.h3.stats().connections_opened);
    try testing.expectEqual(1, deaf.taken.load(.acquire));
}

fn opened(n: u64) fn (*Origin) bool {
    return struct {
        fn f(x: *Origin) bool {
            return x.h3.stats().connections_opened >= n;
        }
    }.f;
}

test "full: a connection that goes while the request waits takes its time with it, and the next one has full_ms again" {
    var options = find.patient;
    options.discovery.full_ms = 1000;
    // A server that answers the sign of life keeps its connection, one that is silent loses it.
    options.connections.silence_ms = 600;
    options.connections.keep_alive_ms = 150;
    var o: Origin = undefined;
    try o.init(options, .{}, .{});
    defer o.deinit();
    var s: Script = undefined;
    try s.init(holdsTheFirst);
    defer s.deinit();
    s.config.streams.max_streams_bidi = 0;
    try learnPort(&o, o.url("localhost"), s.port());
    var caller: Caller = .{ .o = &o, .url = o.url("localhost") };
    try caller.start();
    var joined = false;
    defer if (!joined) {
        s.frozen.store(false, .release);
        caller.thread.join();
    };
    try h.wait(&o, opened(1));
    const first = Io.Clock.awake.now(io);
    // The server falls silent, the connection goes after `silence_ms`, and the next one comes up when it speaks again.
    s.frozen.store(true, .release);
    try h.wait(&o, noneLeft);
    s.frozen.store(false, .release);
    try h.wait(&o, opened(2));
    // `full_ms` after the first connection stood, the request still waits: its time is the second one's.
    const waited = since(first);
    if (waited < 1150) io.sleep(.fromMilliseconds(1150 - waited), .awake) catch {};
    try testing.expect(!caller.done.load(.acquire));
    caller.thread.join();
    joined = true;
    try testing.expect(try caller.got != .http3);
    try testing.expectEqual(1, o.h3.stats().fallbacks);
    try testing.expectEqual(2, o.h3.stats().connections_opened);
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
