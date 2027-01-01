// SPDX-License-Identifier: MIT

//! `Options.Connections.max_memory`: what all connections of a worker hold together, and how `ServerConnection` keeps to its
//! allowance. The rule itself is the endpoint's, and tested there (`quic`, `endpoint_ceiling_test.zig`).

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const testkit = @import("testkit");
const h = @import("serve_harness.zig");
const harness = @import("server_harness.zig");
const serve = @import("serve.zig");
const server = @import("server.zig");
const code = @import("error_code.zig");
const Call = h.Call;
const Client = h.Client;
const Visit = h.Visit;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const mib = 1 << 20;

const large = 60_000;

/// Handlers of "/hold", "/events" and "/socket" stand until it is true.
var go_on: std.atomic.Value(bool) = .init(true);

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (req.connect_protocol) |name| {
        try rw.upgrade(name);
        const w = req.upgraded(rw).?.writer;
        try w.writeAll("open");
        try w.flush();
    }
    if (std.mem.eql(u8, req.path, "/events")) {
        try rw.writeAll("data: open\n\n");
        try rw.flush();
    }
    for ([_][]const u8{ "/hold", "/events", "/socket" }) |path| if (std.mem.eql(u8, req.path, path)) {
        while (!go_on.load(.acquire)) try h.io.sleep(.fromMilliseconds(2), .awake);
        if (path.len > 5) return;
    };
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    if (req.method == .post) return rw.writer().print("{d}", .{try req.reader().discardRemaining()});
    var piece: [1000]u8 = undefined;
    const len: usize = if (std.mem.eql(u8, req.path, "/much")) 4_000_000 else large;
    for (0..len / piece.len) |k| {
        for (&piece, k * piece.len..) |*b, i| b.* = h.octet(i);
        try rw.writeAll(&piece);
    }
}

/// More than a connection that is over holds beside its handlers, and far less than one with bodies nobody has read.
const connection_kept = 16_000 + h.extra;
/// More than a handler that stands holds, of a request with a body: what it has for itself (`server.handlerOwn`), 4 KiB of the body
/// that it may be reading, and the record of the request.
const handler_kept = 36_000;

/// Its credit for all answers is a drop, so what was written stays with the server.
const stingy: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 } };

fn options(max_memory: u64) serve.Options {
    var o = h.plain(handler, null);
    o.connections.max_memory = max_memory;
    // An answer that does not fit waits for its client in its handler, and slow clients are not to have all of them.
    o.handlers.threads = 64;
    o.handlers.per_connection = 2;
    return o;
}

/// Asks until it is served: a refused client comes again, and a rejected request is sent again.
fn persist(c: *Client, address: quic.Address, comptime path: []const u8, len: usize) !void {
    for (0..200) |_| {
        var calls: [3]Call = @splat(.{ .fields = h.request("GET", path) });
        var v: Visit = .{ .client = c, .remote = address, .calls = &calls };
        defer v.deinit();
        try c.run(&v);
        // Closed or refused as a whole, or a request that no handler saw.
        for (&calls) |*x| {
            if (x.end == .dropped or (x.end != .whole and x.code == code.request_rejected)) break;
            try testing.expectEqual(Call.End.whole, x.end);
            try testing.expectEqual(len, x.body.items.len);
        } else return;
        try h.io.sleep(.fromMilliseconds(20), .awake);
    }
    return error.NeverServed;
}

test "max_memory: slow clients cannot make the server hold more, others are served meanwhile, and afterwards all is as before" {
    const top = 8 * mib;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, options(top));
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    errdefer std.debug.print("{any}\n", .{s.stats()});
    var calls: [24][20]Call = @splat(@splat(.{ .fields = h.request("GET", "/large"), .appetite = 0 }));
    var slow: [24]Visit = undefined;
    for (&slow, &calls) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .config = &stingy, .stay = true };
    defer for (&slow) |*v| v.deinit();
    var most: u64 = 0;
    for (&slow, 0..) |*v, i| {
        try c.send(v);
        if (i % 2 == 0) try persist(&c, s.address(), "/large", large) else try persist(&c, s.address(), "/ok", 2);
        most = @max(most, s.stats().transport.memory_held);
    }
    for (0..100) |_| {
        most = @max(most, s.stats().transport.memory_held);
        try h.io.sleep(.fromMilliseconds(5), .awake);
    }
    const t = s.stats().transport;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("max_memory {d}: at most {d} seen, {d} refused, {d} closed\n", .{ top, most, t.memory_refused, t.memory_closed });
    // They hold what they may, and nobody goes for it.
    try testing.expectEqual(@as(u64, 0), t.memory_closed);
    // One turn of a connection, and what 8 threads write before the worker looks again.
    try testing.expect(most > top / 2 and most <= top + 2 * mib);
    // Those that are left take what is theirs after all, 2000 octets at a time.
    for (&slow) |*v| c.change(v, {}, struct {
        fn f(_: void, x: *Visit) void {
            for (x.calls) |*call| call.appetite = std.math.maxInt(usize);
            x.stay = false;
        }
    }.f);
    try persist(&c, s.address(), "/large", large);
    // Every octet that was counted is given back, whoever freed it.
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            const now = x.stats();
            return now.connections == 0 and now.transport.memory_held == 0;
        }
    }.f);
}

test "max_memory: of bodies that are collected the oldest stays and the others are rejected, and who brings more than the whole in one is closed" {
    var s: serve.Server = undefined;
    var o = options(8 * mib);
    o.http.max_body_bytes = 64 * mib; // of a connection
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    errdefer std.debug.print("{any}\n", .{s.stats()});
    var one = [_]Call{.{ .fields = h.request("GET", "/ok") }};
    var idle: Visit = .{ .client = &c, .remote = s.address(), .calls = &one, .stay = true };
    defer idle.deinit();
    try c.send(&idle);
    // 18 MB, and none of them ends.
    var calls: [20]Call = @splat(.{ .fields = h.request("POST", "/"), .upload = 900_000, .hold_end = true });
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .stay = true };
    defer v.deinit();
    try c.send(&v);
    try c.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            for (x.calls[1..]) |*y| if (y.end == .open) return false;
            return x.calls[0].sent == 900_000;
        }
    }.f);
    for (calls[1..]) |*x| try testing.expect(x.end == .reset and x.code == code.request_rejected);
    try testing.expectEqual(Call.End.open, calls[0].end);
    try testing.expectEqual(@as(u64, 0), s.stats().transport.memory_closed);
    try testing.expectEqual(@as(u64, 19), s.stats().rejected);
    c.quit(&v);
    // 9 MB in one.
    var big = [_]Call{.{ .fields = h.request("POST", "/"), .upload = 9_000_000, .hold_end = true }};
    var w: Visit = .{ .client = &c, .remote = s.address(), .calls = &big, .stay = true };
    defer w.deinit();
    try c.run(&w);
    try testing.expectEqual(@as(?@TypeOf(w.closed.?), .{ .application = code.excessive_load }), w.closed);
    // The worker publishes its counters after the turn that sent the close: the client may have read it first.
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            return x.stats().transport.memory_closed != 0;
        }
    }.f);
    try testing.expectEqual(@as(u64, 1), s.stats().transport.memory_closed);
    try testing.expect(!idle.over());
    c.leave(&idle);
    try c.join(&idle);
    try one[0].status("200");
}

/// Between clients and a server. A connection the clients have had `deaf_after` octets of gets nothing more, so they acknowledge
/// nothing more, and what they send still arrives.
const Relay = struct {
    socket: std.Io.net.Socket,
    server: std.Io.net.IpAddress,
    deaf_after: usize,
    /// By the connection ID the server sends to.
    ids: [64]u64 = undefined,
    had: [64]usize = @splat(0),
    len: usize = 0,
    deaf: std.atomic.Value(u32) = .init(0),
    over: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    fn start(r: *Relay, server_port: u16, deaf_after: usize) !void {
        const any: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        r.* = .{ .socket = try any.bind(h.io, .{ .mode = .dgram }), .server = .{ .ip4 = .loopback(server_port) }, .deaf_after = deaf_after };
        errdefer r.socket.close(h.io);
        r.thread = try .spawn(.{}, run, .{r});
    }

    fn stop(r: *Relay) void {
        r.over.store(true, .release);
        r.thread.join();
        r.socket.close(h.io);
    }

    fn run(r: *Relay) void {
        var client: ?std.Io.net.IpAddress = null;
        var buffer: [2048]u8 = undefined;
        while (!r.over.load(.acquire)) {
            const m = r.socket.receiveTimeout(h.io, &buffer, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } }) catch continue;
            if (m.from.getPort() != r.server.getPort()) {
                client = m.from;
                r.socket.send(h.io, &r.server, m.data) catch {};
            } else if (client) |*to_client| {
                if (r.passes(m.data)) r.socket.send(h.io, to_client, m.data) catch {};
            }
        }
    }

    fn passes(r: *Relay, d: []const u8) bool {
        if (d.len < 9 or d[0] & 0x80 != 0) return true;
        const id = std.mem.readInt(u64, d[1..9], .big);
        const i = std.mem.findScalar(u64, r.ids[0..r.len], id) orelse blk: {
            if (r.len == r.ids.len) return true;
            r.ids[r.len] = id;
            r.len += 1;
            break :blk r.len - 1;
        };
        if (r.had[i] >= r.deaf_after) return false;
        r.had[i] += d.len;
        if (r.had[i] >= r.deaf_after) _ = r.deaf.fetchAdd(1, .release);
        return true;
    }
};

/// Clients come until one is refused, and each acknowledges nothing any more after `deaf_after` octets. All they hold is free after
/// about one `write_timeout`, however many requests they have left.
fn fallSilent(comptime path: []const u8, deaf_after: usize) !void {
    // Longer than it takes until one is refused, or the first of them go before the last ones come: up to 3 s in Debug.
    const patience = 7;
    var o = options(4 * mib);
    o.http.write_timeout = patience * second;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var relay: Relay = undefined;
    try relay.start(s.address().getPort(), deaf_after);
    defer relay.stop();
    var through = s.address();
    through.setPort(relay.socket.address.getPort());
    var c: Client = undefined;
    try c.init(through);
    defer c.deinit();
    errdefer std.debug.print("{any}\n", .{s.stats()});
    // Their PINGs keep them.
    const config: quic.connection.Config = .{ .keep_alive_ms = 200 };
    var calls: [40][20]Call = @splat(@splat(.{ .fields = h.request("GET", path) }));
    var silent: [40]Visit = undefined;
    for (&silent, &calls) |*v, *x| v.* = .{ .client = &c, .remote = through, .calls = x, .config = &config, .stay = true };
    defer for (&silent) |*v| v.deinit();
    // One after the other.
    for (&silent, 0..) |*v, i| {
        try c.send(v);
        for (0..5000) |_| {
            if (relay.deaf.load(.acquire) > i or s.stats().transport.memory_refused != 0) break;
            try h.io.sleep(.fromMilliseconds(1), .awake);
        }
        try h.io.sleep(.fromMilliseconds(30), .awake);
        if (s.stats().transport.memory_refused != 0) break;
    } else return error.NobodyRefused;
    const full = s.stats();
    try testing.expect(full.transport.memory_held > 3 * mib);
    const began = std.Io.Clock.awake.now(h.io);
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            const t = x.stats();
            return t.connections == 0 and t.transport.memory_held == 0;
        }
    }.f);
    const took = began.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds();
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{s}: {d} silent ones held {d}, all of it free after {d} ms\n", .{ path, full.connections, full.transport.memory_held, took });
    try testing.expect(took < 2 * patience * 1000);
    // Not for the memory.
    try testing.expectEqual(@as(u64, 0), s.stats().transport.memory_closed);
    var direct: Client = undefined;
    try direct.init(s.address());
    defer direct.deinit();
    try persist(&direct, s.address(), "/ok", 2);
}

test "max_memory: clients that fall silent have all they hold for one write_timeout, with long answers" {
    try fallSilent("/much", 1_000_000);
}

test "max_memory: clients that fall silent have all they hold for one write_timeout, with answers the transport has whole" {
    try fallSilent("/large", 300_000);
}

const filler: [15_800]u8 = @splat('q');
const long_head = [_]h.Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":authority", .value = "localhost" },
    .{ .name = ":path", .value = "/large" },
    .{ .name = "cookie", .value = &filler },
};

/// `crowd` clients come while all is empty, then each asks for 99 pages, a few at a time, and takes no answer. Three honest uploads
/// are under way meanwhile.
fn manyWait(comptime crowd: usize, small: u64, call: Call) !void {
    const top = small + (crowd + 3) * h.extra;
    const calls = try testing.allocator.alloc([100]Call, crowd);
    defer testing.allocator.free(calls);
    const bad = try testing.allocator.alloc(Visit, crowd);
    defer testing.allocator.free(bad);
    var bodies: [3][1]Call = @splat(@splat(.{ .fields = h.request("POST", "/"), .upload = 60_000, .hold_end = true }));
    var honest: [3]Visit = undefined;
    var o = options(top);
    o.http.max_body_bytes = 64 * mib;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    // It acknowledges everything and gives next to no credit for answers.
    const config: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 200 };
    for (&honest, &bodies) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
    defer for (&honest) |*v| v.deinit();
    for (bad, calls) |*v, *x| {
        x[0] = .{ .fields = h.request("GET", "/ok") };
        for (x[1..]) |*y| {
            y.* = call;
            y.go = false;
            y.appetite = 0;
        }
        v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config };
    }
    defer for (bad) |*v| v.deinit();
    defer c.deinit();
    for (&honest) |*v| try c.send(v);
    for (bad) |*v| try c.send(v);
    try h.io.sleep(.fromMilliseconds(1000), .awake);
    const before = s.stats();
    var most: u64 = 0;
    for (1..100) |k| {
        for (bad) |*v| c.change(v, k, struct {
            fn f(i: usize, x: *Visit) void {
                x.calls[i].go = true;
            }
        }.f);
        most = @max(most, s.stats().transport.memory_held);
        try h.io.sleep(.fromMilliseconds(30), .awake);
    }
    for (0..100) |_| {
        most = @max(most, s.stats().transport.memory_held);
        try h.io.sleep(.fromMilliseconds(10), .awake);
    }
    const t = s.stats().transport;
    var gone: usize = 0;
    for (&honest) |*v| gone += @intFromBool(v.over());
    var bad_gone: usize = 0;
    var rejected: usize = 0;
    var wire: u64 = 0;
    for (bad) |*v| {
        bad_gone += @intFromBool(v.over());
        wire = @max(wire, v.on_wire);
        c.lock.lockUncancelable(h.io);
        defer c.lock.unlock(h.io);
        for (v.calls) |*x| rejected += @intFromBool(x.end == .reset and x.code == code.request_rejected);
    }
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{d} clients with 99 requests of {d} octets: ceiling {d}, held before {d} by {d}, most {d}, now {d}; closed {d}: honest {d} of 3, of the others {d}; {d} requests rejected; refused {d}; each sent {d}\n", .{ crowd, if (call.half != 0) call.half else call.fields[call.fields.len - 1].value.len, top, before.transport.memory_held, before.connections, most, t.memory_held, t.memory_closed, gone, bad_gone, rejected, t.memory_refused, wire });
    try testing.expectEqual(@as(usize, 0), gone);
    try testing.expect(most <= top + top / 16);
    // The server counts more: of a head that was only half sent the client here hears nothing.
    try testing.expect(s.stats().rejected >= rejected and s.stats().rejected > 100);
}

test "max_memory: what a closed upload held is free although its handler has not returned, so no more are closed than have to be" {
    const top = mib + mib / 2 + 24 * h.extra;
    go_on.store(false, .release);
    defer go_on.store(true, .release);
    var bodies: [24][1]Call = @splat(@splat(.{ .fields = h.request("POST", "/hold"), .upload = 90_000, .go = false }));
    var all: [24]Visit = undefined;
    var o = options(top);
    o.http.max_body_bytes = mib;
    o.http.stream_request = struct {
        fn f(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
            return true;
        }
    }.f;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer go_on.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    for (&all, &bodies) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
    defer for (&all) |*v| v.deinit();
    defer c.deinit();
    // They come while next to nothing is held, with the credit of that moment. Six at a time: a handshake takes more than what is
    // left of it, and all at once may be more than there is.
    for ([_]usize{ 0, 6, 12, 18 }) |from| {
        for (all[from..][0..6]) |*v| try c.send(v);
        const Came = struct { s: *serve.Server, n: usize };
        try h.wait(Came{ .s = &s, .n = from + 6 }, struct {
            fn f(x: Came) bool {
                return x.s.stats().connections == x.n;
            }
        }.f);
    }
    try h.io.sleep(.fromMilliseconds(600), .awake);
    for (&all) |*v| c.change(v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[0].go = true;
        }
    }.f);
    try h.io.sleep(.fromMilliseconds(1500), .awake);
    // No handler has returned, and what each has for itself is not free, nor its connection for a while. And nobody is closed for
    // the last 32nd.
    const Kept = struct {
        fn to(x: serve.Stats) bool {
            return x.transport.memory_held <= top + top / 32 + x.transport.memory_closed * (handler_kept + h.extra);
        }
    };
    // On a slow machine they are still being taken and closed.
    var t = s.stats();
    for (0..500) |_| {
        if (t.transport.memory_closed != 0 and Kept.to(t)) break;
        try h.io.sleep(.fromMilliseconds(10), .awake);
        t = s.stats();
    }
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("24 uploads of 90,000 nobody reads: ceiling {d}, held {d}, closed {d}, connections {d}\n", .{ top, t.transport.memory_held, t.transport.memory_closed, t.connections });
    try testing.expect(t.transport.memory_closed != 0 and Kept.to(t));
    go_on.store(true, .release);
    var whole: usize = 0;
    for (&all) |*v| {
        try c.until(v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.over() or x.calls[0].end != .open;
            }
        }.f);
        whole += @intFromBool(v.calls[0].end == .whole);
    }
    const closed = s.stats().transport.memory_closed;
    try testing.expect(closed < 16);
    try testing.expectEqual(24 - closed, whole);
}

// Waves of clients send bodies nobody reads yet, close at once and come back as new ones, beside an honest upload and an
// honest reader that takes nothing yet. Their handlers stand. What the clients sent and nobody will read is given back in
// the turn in which the server hears of the close (`at_once`), and not only when no handler has anything of the
// connection any more, or once it has drained.
fn closedClients(comptime at_once: bool) !void {
    const waves = 4;
    const crowd = 4;
    go_on.store(false, .release);
    defer go_on.store(true, .release);
    var o = options(16 * mib);
    o.http.max_body_bytes = mib;
    o.http.stream_request = struct {
        fn f(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
            return true;
        }
    }.f;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer go_on.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    errdefer std.debug.print("{any}\n", .{s.stats()});
    var upload = [_]Call{.{ .fields = h.request("POST", "/hold"), .upload = 90_000, .hold_end = true }};
    var download = [_]Call{.{ .fields = h.request("GET", "/large"), .appetite = 0 }};
    var uploader: Visit = .{ .client = &c, .remote = s.address(), .calls = &upload, .stay = true };
    var reader: Visit = .{ .client = &c, .remote = s.address(), .calls = &download, .stay = true };
    defer uploader.deinit();
    defer reader.deinit();
    try c.send(&uploader);
    try c.send(&reader);
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            return x.stats().requests == 2;
        }
    }.f);
    try h.io.sleep(.fromMilliseconds(200), .awake);
    const before = s.stats().transport.memory_held;
    var bad: [waves][crowd][2]Call = @splat(@splat(@splat(.{ .fields = h.request("POST", "/hold"), .upload = 400_000, .hold_end = true })));
    var visits: [waves][crowd]Visit = undefined;
    // The server's probe timeout has the peer's `max_ack_delay` in it: these connections drain for most of a minute, far
    // longer than what is waited for below.
    const config: quic.connection.Config = .{ .max_ack_delay_ms = 16_000, .keep_alive_ms = 200 };
    for (&visits, &bad) |*wave, *calls| for (wave, calls) |*v, *x| {
        v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config };
    };
    defer for (&visits) |*wave| for (wave) |*v| v.deinit();
    const Held = struct { s: *serve.Server, bound: u64, running: usize = 0 };
    for (&visits, 1..) |*wave, n| {
        const empty = s.stats().transport.memory_held;
        for (wave) |*v| try c.send(v);
        // Until much of what they send is held, and both handlers of each stand: the second request begins when the first has no
        // credit left, and with fewer handlers the bound below would say less.
        try h.wait(Held{ .s = &s, .bound = empty + crowd * 150_000, .running = 1 + n * crowd * 2 }, struct {
            fn f(x: Held) bool {
                const now = x.s.stats();
                return now.running == x.running and now.transport.memory_held >= x.bound;
            }
        }.f);
        for (wave) |*v| c.quit(v);
        for (wave) |*v| try c.join(v);
        if (!at_once) continue;
        // Of each the connection and its two handlers.
        h.wait(Held{ .s = &s, .bound = empty + crowd * (connection_kept + 2 * handler_kept) }, struct {
            fn f(x: Held) bool {
                return x.s.stats().transport.memory_held <= x.bound;
            }
        }.f) catch |err| {
            std.debug.print("before the wave {d}, bound {d}\n", .{ empty, empty + crowd * (connection_kept + 2 * handler_kept) });
            return err;
        };
        if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("closed, handlers standing: {d} more than before the wave\n", .{s.stats().transport.memory_held -| empty});
    }
    const full = s.stats().transport.memory_held;
    go_on.store(true, .release);
    // What stays of each is the connection itself.
    const bound = before + waves * crowd * connection_kept;
    h.wait(Held{ .s = &s, .bound = bound }, struct {
        fn f(x: Held) bool {
            const now = x.s.stats();
            return now.running == 1 and now.transport.memory_held <= x.bound;
        }
    }.f) catch |err| {
        std.debug.print("before {d}, full {d}, bound {d}\n", .{ before, full, bound });
        return err;
    };
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{d} closed clients: held {d} before them, {d} while their handlers stood, then {d}\n", .{ waves * crowd, before, full, s.stats().transport.memory_held });
    // The honest ones are still there, and are served.
    try testing.expectEqual(@as(u64, 0), s.stats().transport.memory_closed);
    try testing.expect(!uploader.over() and !reader.over());
    c.change(&uploader, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[0].hold_end = false;
        }
    }.f);
    c.change(&reader, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls[0].appetite = std.math.maxInt(usize);
        }
    }.f);
    for ([_]*Visit{ &uploader, &reader }) |v| try c.until(v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.calls[0].end != .open;
        }
    }.f);
    try upload[0].status("200");
    try testing.expectEqualStrings("90000", upload[0].body.items);
    try download[0].status("200");
    try testing.expectEqual(@as(usize, large), download[0].body.items.len);
}

test "max_memory: of clients that have closed, what was left unread is free as soon as their handlers return" {
    try closedClients(false);
}

test "max_memory: of clients that have closed, what was left unread is free at once, while their handlers stand" {
    try closedClients(true);
}

test "max_memory: datagrams nobody reads keep to the ceiling, and nobody is closed for them" {
    const top = 4 * mib;
    go_on.store(false, .release);
    defer go_on.store(true, .release);
    const tunnel = [_]h.Field{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "chat" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/hold" },
    };
    var calls: [24][2]Call = @splat(@splat(.{ .fields = &tunnel, .hold_end = true, .datagrams = 1000 }));
    var bad: [24]Visit = undefined;
    var o = options(top);
    o.http.connect_protocols = &.{"chat"};
    o.http.datagrams = .{ .queue = 2000, .octets = mib };
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer go_on.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    const config: quic.connection.Config = .{ .datagrams = .{ .max_frame_size = 1400 }, .keep_alive_ms = 100 };
    for (&bad, &calls) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config, .limits = .{ .datagrams = true } };
    defer for (&bad) |*v| v.deinit();
    defer c.deinit();
    for (&bad) |*v| try c.send(v);
    var most: u64 = 0;
    var unsent: usize = 48_000;
    // Three seconds, and on a busy machine as much longer as it takes to get half of them out (60 s at most).
    for (0..6000) |k| {
        most = @max(most, s.stats().transport.memory_held);
        unsent = 0;
        {
            c.lock.lockUncancelable(h.io);
            defer c.lock.unlock(h.io);
            for (&calls) |*x| for (x) |*y| {
                unsent += y.datagrams;
            };
        }
        if (k >= 300 and unsent < 24_000 and most > top / 2) break;
        try h.io.sleep(.fromMilliseconds(10), .awake);
    }
    const t = s.stats().transport;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("24 clients with 2 tunnels and {d} datagrams of 1000 octets in all: ceiling {d}, most {d}, now {d}, closed {d}\n", .{ 48_000 - unsent, top, most, t.memory_held, t.memory_closed });
    try testing.expect(unsent < 24_000);
    try testing.expectEqual(@as(u64, 0), t.memory_closed);
    try testing.expect(most > top / 2 and most <= top + top / 16);
}

test "max_memory: beside an open event stream and an open WebSocket small requests are served, also when little is left" {
    const top = 2 * mib;
    go_on.store(false, .release);
    defer go_on.store(true, .release);
    const socket = [_]h.Field{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/socket" },
        .{ .name = "sec-websocket-version", .value = "13" },
    };
    const events = h.request("GET", "/events");
    // One connection has the one, one the other, one both.
    const opens = [3][2][]const h.Field{ .{ events, events }, .{ &socket, &socket }, .{ events, &socket } };
    var calls: [3][10]Call = undefined;
    var open: [3]Visit = undefined;
    var others: [24][99]Call = @splat(@splat(.{ .fields = h.request("GET", "/large"), .appetite = 0 }));
    var bad: [24]Visit = undefined;
    var o = options(top);
    o.http.websocket = true;
    o.handlers.per_connection = 4;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer go_on.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    for (&open, &calls, &opens) |*v, *x, two| {
        for (x, 0..) |*y, i| y.* = .{ .fields = if (i < 2) two[i] else h.request("GET", "/ok"), .go = i < 2, .hold_end = i < 2 and two[i].ptr == &socket };
        v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
    }
    defer for (&open) |*v| v.deinit();
    const config: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 200 };
    for (&bad, &others) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config };
    defer for (&bad) |*v| v.deinit();
    defer c.deinit();
    for (&open) |*v| {
        try c.send(v);
        try c.until(v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.calls[0].body.items.len != 0 and x.calls[1].body.items.len != 0;
            }
        }.f);
    }
    for (&bad) |*v| try c.send(v);
    try h.io.sleep(.fromMilliseconds(1200), .awake);
    const full = s.stats().transport;
    // So little was free that requests were rejected for it.
    try testing.expect(s.stats().rejected != 0 and full.memory_held > top / 2);
    var took: i64 = 0;
    // One after another, and then four at once.
    for ([_]struct { usize, usize }{ .{ 2, 3 }, .{ 3, 4 }, .{ 4, 5 }, .{ 5, 6 }, .{ 6, 10 } }) |part| for (&open) |*v| {
        const began = std.Io.Clock.awake.now(h.io);
        c.change(v, part, struct {
            fn f(p: @TypeOf(part), x: *Visit) void {
                for (x.calls[p[0]..p[1]]) |*y| y.go = true;
            }
        }.f);
        try c.until(v, part, struct {
            fn f(p: @TypeOf(part), x: *Visit) bool {
                for (x.calls[p[0]..p[1]]) |*y| if (y.end == .open) return false;
                return true;
            }
        }.f);
        took = @max(took, began.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds());
        for (v.calls[part[0]..part[1]]) |*y| {
            try testing.expectEqual(Call.End.whole, y.end);
            try testing.expectEqualStrings("ok", y.body.items);
        }
        for (v.calls[0..2]) |*y| try testing.expectEqual(Call.End.open, y.end);
    };
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("beside open streams: held {d} of {d}, now {d}; the longest wait of a small request {d} ms\n", .{ full.memory_held, top, s.stats().transport.memory_held, took });
    try testing.expect(took < 1000);
}

test "a handler takes what the server reckons with, with a small response buffer and a large one" {
    for ([_]usize{ 1000, 4096, 100_000 }) |buffer| {
        go_on.store(false, .release);
        defer go_on.store(true, .release);
        var o = options(64 * mib);
        o.http.response_buffer_size = buffer;
        o.handlers.per_connection = 8;
        o.http.stream_request = struct {
            fn f(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
                return true;
            }
        }.f;
        var s: serve.Server = undefined;
        try h.begin(&s, h.steady, o);
        defer s.deinit();
        defer go_on.store(true, .release);
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        var calls: [9]Call = @splat(.{ .fields = h.request("GET", "/hold"), .go = false });
        calls[0] = .{ .fields = h.request("GET", "/ok") };
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .stay = true };
        defer v.deinit();
        try c.send(&v);
        try c.until(&v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                return x.calls[0].end != .open;
            }
        }.f);
        // The first request is over at the server too, and what it held has gone.
        const Rest = struct { s: *serve.Server, last: u64 = 0, same: u32 = 0 };
        var rest: Rest = .{ .s = &s };
        try h.wait(&rest, struct {
            fn f(x: *Rest) bool {
                const now = x.s.stats();
                x.same = if (now.running == 0 and now.transport.memory_held == x.last) x.same + 1 else 0;
                x.last = now.transport.memory_held;
                return x.same == 20;
            }
        }.f);
        const before = rest.last;
        c.change(&v, {}, struct {
            fn f(_: void, x: *Visit) void {
                for (x.calls[1..]) |*y| y.go = true;
            }
        }.f);
        const said = server.handlerOwn(buffer);
        // `memory_held` is what the worker saw in its last turn, and once all handlers stand there is none: a datagram that is
        // nobody's gives it one.
        const nudge = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(h.io, .{ .mode = .dgram });
        defer nudge.close(h.io);
        const Each = struct { s: *serve.Server, nudge: *const std.Io.net.Socket, before: u64, least: u64, most: u64, each: u64 = 0 };
        var own: Each = .{ .s = &s, .nudge = &nudge, .before = before, .least = said * 3 / 4, .most = said + said / 4 + 3000 };
        const reached = h.wait(&own, struct {
            fn f(y: *Each) bool {
                const server_at: std.Io.net.IpAddress = .{ .ip4 = .loopback(y.s.address().getPort()) };
                y.nudge.send(h.io, &server_at, "x") catch {};
                const now = y.s.stats();
                y.each = (now.transport.memory_held -| y.before) / 8;
                return now.running == 8 and y.each > y.least and y.each < y.most;
            }
        }.f);
        if (testkit.getEnv("HTTP3_STATS") != null or std.meta.isError(reached)) std.debug.print("a handler with a buffer of {d}: {d} with its request, reckoned {d}\n", .{ buffer, own.each, said });
        try reached;
        go_on.store(true, .release);
        try c.until(&v, {}, struct {
            fn f(_: void, x: *Visit) bool {
                for (x.calls) |*y| if (y.end == .open) return false;
                return true;
            }
        }.f);
    }
}

/// A page of 100 small requests at once, beside `crowd` clients that take none of the answers they asked for. What is rejected is
/// asked for again, by the same client over a new connection. Whole in the end; the result is how many were rejected at first.
fn pageBeside(comptime crowd: usize, comptime each: usize, top: u64) !usize {
    const calls = try testing.allocator.alloc([each]Call, crowd);
    defer testing.allocator.free(calls);
    const bad = try testing.allocator.alloc(Visit, crowd);
    defer testing.allocator.free(bad);
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, options(top));
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    const config: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 200 };
    for (bad, calls) |*v, *x| {
        x.* = @splat(.{ .fields = h.request("GET", "/large"), .appetite = 0 });
        v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config };
    }
    defer for (bad) |*v| v.deinit();
    defer c.deinit();
    for (bad) |*v| try c.send(v);
    try h.io.sleep(.fromMilliseconds(700), .awake);
    const before = s.stats().transport;
    var browser: Client = undefined;
    try browser.init(s.address());
    defer browser.deinit();
    const began = std.Io.Clock.awake.now(h.io);
    var first: usize = 0;
    var left: usize = 100;
    var visits: usize = 0;
    var turned_away: usize = 0;
    while (left != 0) : (visits += 1) {
        // How often it is refused is up to the others.
        const so_far = began.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds();
        // 13 to 16 visits and 2 s as a rule. The time only ends a page that never comes through.
        if (visits - turned_away >= 40 or so_far >= 60_000) {
            std.debug.print("{d} of 100 left after {d} visits, {d} of them refused, and {d} ms, {any}\n", .{ left, visits, turned_away, so_far, s.stats() });
            return error.PageNeverWhole;
        }
        var page: [100]Call = @splat(.{ .fields = h.request("GET", "/ok") });
        var v: Visit = .{ .client = &browser, .remote = s.address(), .calls = page[0..left] };
        defer v.deinit();
        browser.run(&v) catch |err| {
            // Who waits for what.
            std.debug.print("visit {d}, {d} asked for: {t}, closed {any}, {t}, {any}\n", .{ visits, left, err, v.closed, v.state.load(.monotonic), s.stats() });
            for (page[0..left]) |*x| std.debug.print("{t} sent {} head {d} body {d}, ", .{ x.end, x.sent_end, x.text.items.len, x.body.items.len });
            return err;
        };
        if (v.closed) |why| if (std.meta.eql(why, .{ .transport = 0x02 })) {
            // CONNECTION_REFUSED, since next to nothing is free: a browser takes HTTP/2 then. This one comes again.
            // The worker shows its counts at the end of its turn, the refusal has gone out before that.
            try h.wait(.{ &s, before.memory_refused }, struct {
                fn f(x: struct { *serve.Server, u64 }) bool {
                    return x[0].stats().transport.memory_refused > x[1];
                }
            }.f);
            turned_away += 1;
            try h.io.sleep(.fromMilliseconds(20), .awake);
            continue;
        };
        var rejected: usize = 0;
        for (page[0..left]) |*x| switch (x.end) {
            .whole => try testing.expectEqualStrings("ok", x.body.items),
            else => {
                try testing.expectEqual(@as(u62, code.request_rejected), x.code);
                rejected += 1;
            },
        };
        if (visits == turned_away) first = rejected;
        left = rejected;
    }
    const took = began.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds();
    const t = s.stats().transport;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("a page of 100 beside {d} slow ones with {d} requests each: ceiling {d}, held {d} before; {d} rejected at first, whole after {d} visits, {d} of them refused, and {d} ms; closed {d}, refused {d}\n", .{ crowd, each, top, before.memory_held, first, visits, turned_away, took, t.memory_closed, t.memory_refused });
    try testing.expectEqual(@as(u64, 0), t.memory_closed);
    return first;
}

test "max_memory: a page of 100 requests at once is served beside 100 slow clients and none is rejected; with little left those are that pass their part, and come through when they are sent again" {
    try testing.expectEqual(@as(usize, 0), try pageBeside(100, 1, 64 * mib));
    // Slow clients keep what they hold, so some 18 to 21 of them fill 2 MiB and from there on each new client is refused for as
    // long as they stay (SPEC, "The ceiling" of `quic`: 570 for 64 MiB). The page needs fewer beside it: with 24 it stood before a
    // full server now and then, with 36 in every second run.
    try testing.expect(try pageBeside(12, 99, 2 * mib) != 0);
}

/// The ceiling of the two below: `HTTP3_CROWD=<octets>`.
fn crowded() !u64 {
    return std.fmt.parseInt(u64, testkit.getEnv("HTTP3_CROWD") orelse return 8 * mib, 10);
}

/// Clients come one after another until one is refused, each with 99 requests at once and no wish for an answer. The most
/// that was held.
fn untilRefused(top: u64, call: Call) !u64 {
    // One client has room for 256.
    const many = testkit.getEnv("HTTP3_CROWD") != null;
    const most_clients: usize = if (many) 1250 else 250;
    const calls = try testing.allocator.alloc([99]Call, most_clients);
    defer testing.allocator.free(calls);
    const bad = try testing.allocator.alloc(Visit, most_clients);
    defer testing.allocator.free(bad);
    var s: serve.Server = undefined;
    var o = options(top);
    o.connections.max = 2000;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var some: [5]Client = undefined;
    for (&some) |*c| try c.init(s.address());
    const config: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 200 };
    for (bad, calls, 0..) |*v, *x, i| {
        for (x) |*y| {
            y.* = call;
            y.appetite = 0;
        }
        v.* = .{ .client = &some[if (many) i % 5 else 0], .remote = s.address(), .calls = x, .stay = true, .config = &config };
    }
    defer for (bad) |*v| v.deinit();
    defer for (&some) |*c| c.deinit();
    var most: u64 = 0;
    // How long at a stretch it was passed.
    var above: i64 = 0;
    var under = std.Io.Clock.awake.now(h.io);
    const Look = struct {
        fn at(server_: *serve.Server, whole: u64, m: *u64, a: *i64, u: *std.Io.Timestamp) void {
            const held = server_.stats().transport.memory_held;
            m.* = @max(m.*, held);
            const now = std.Io.Clock.awake.now(h.io);
            if (held > whole) a.* = @max(a.*, u.durationTo(now).toMilliseconds()) else u.* = now;
        }
    };
    var came: usize = 0;
    while (came < bad.len and s.stats().transport.memory_refused == 0) : (came += 1) {
        try bad[came].client.send(&bad[came]);
        for (0..5) |_| {
            try h.io.sleep(.fromMilliseconds(5), .awake);
            Look.at(&s, top, &most, &above, &under);
        }
    }
    for (0..500) |i| {
        Look.at(&s, top, &most, &above, &under);
        const x = s.stats().transport;
        // On a slow machine the last of them are still on their way.
        if (i >= 100 and x.memory_refused != 0 and x.memory_held <= top) break;
        try h.io.sleep(.fromMilliseconds(10), .awake);
    }
    const t = s.stats();
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("one after another, 99 requests of {d} octets each: ceiling {d}, {d} came, {d} are there, refused {d}, closed {d}, most {d}, above it for {d} ms at most, now {d}\n", .{ if (call.half != 0) call.half else call.fields[call.fields.len - 1].value.len, top, came, t.connections, t.transport.memory_refused, t.transport.memory_closed, most, above, t.transport.memory_held });
    try testing.expect(t.transport.memory_refused != 0);
    try testing.expectEqual(@as(u64, 0), t.transport.memory_closed);
    // All of them can send at once what each always has credit for, and long heads make them do it.
    try testing.expect(most <= top + t.connections * (16 << 10));
    // It does not stay there.
    try testing.expect(above < 3000);
    return most;
}

test "max_memory: clients whose requests wait keep to the ceiling however many come, until new ones are refused" {
    // Short heads stay within a sixteenth of it, but for a worker that is late: more is there when it comes back (2 of 168
    // runs with twelve at once, a seventh at most). So one round of three has to show it.
    const top = try crowded();
    for (0..3) |_| {
        if (try untilRefused(top, .{ .fields = h.request("GET", "/large") }) <= top + top / 16) return;
    }
    return error.CeilingPassedEachTime;
}

test "max_memory: clients with half a head keep to the ceiling however many come, until new ones are refused" {
    _ = try untilRefused(try crowded(), .{ .fields = h.request("GET", "/large"), .half = 15_000 });
}

test "max_memory: small requests that wait keep to the ceiling, and no upload is closed for them" {
    try manyWait(24, 2 * mib, .{ .fields = h.request("GET", "/large") });
}

test "max_memory: long heads of requests that wait keep to the ceiling, and no upload is closed for them" {
    try manyWait(24, 8 * mib, .{ .fields = &long_head });
    try manyWait(12, 8 * mib, .{ .fields = &long_head });
}

test "max_memory: heads that do not come to their end keep to the ceiling, and no upload is closed for them" {
    try manyWait(24, 8 * mib, .{ .fields = h.request("GET", "/large"), .half = 15_000 });
}

var hold: std.atomic.Value(bool) = .init(true);
var running: std.atomic.Value(u32) = .init(0);

/// It has the body, and waits for something else.
fn busy(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    _ = running.fetchAdd(1, .monotonic);
    defer _ = running.fetchSub(1, .monotonic);
    while (hold.load(.monotonic)) try h.io.sleep(.fromMilliseconds(5), .awake);
}

test "max_memory: what handlers hold for clients that have gone does not close those that are there, nor what they hold for those that stay" {
    try handlersHold(true);
    try handlersHold(false);
}

fn handlersHold(gone: bool) !void {
    hold.store(true, .monotonic);
    var o = h.plain(busy, null);
    o.connections.max_memory = 4 * mib;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer hold.store(false, .monotonic);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var one: [5][1]Call = @splat(@splat(.{ .fields = h.request("GET", "/ok") }));
    var idle: [5]Visit = undefined;
    for (&idle, &one) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
    defer for (&idle) |*v| v.deinit();
    for (&idle) |*v| try c.send(v);
    try h.io.sleep(.fromMilliseconds(300), .awake);
    var calls: [6][1]Call = @splat(@splat(.{ .fields = h.request("POST", "/"), .upload = 900_000 }));
    var bad: [6]Visit = undefined;
    for (&bad, &calls) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
    defer for (&bad) |*v| v.deinit();
    for (&bad) |*v| {
        const before = running.load(.monotonic);
        try c.send(v);
        // It has a handler, or is rejected, closed or not let in.
        try c.until(v, before, struct {
            fn f(n: u32, x: *Visit) bool {
                return running.load(.monotonic) > n or x.over() or x.calls[0].end != .open;
            }
        }.f);
        if (gone) c.quit(v);
    }
    try h.io.sleep(.fromMilliseconds(700), .awake);
    // Anything that arrives has the worker look.
    var last = [_]Call{.{ .fields = h.request("GET", "/ok") }};
    var late: Visit = .{ .client = &c, .remote = s.address(), .calls = &last };
    defer late.deinit();
    try c.run(&late);
    const t = s.stats().transport;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("held {d} by {d} handlers, their clients gone: {}: {d} refused, {d} closed\n", .{ t.memory_held, running.load(.monotonic), gone, t.memory_refused, t.memory_closed });
    try testing.expect(running.load(.monotonic) >= 3);
    if (gone) {
        // It is nobody's: new ones are refused, and nobody is closed for it.
        try testing.expect(t.memory_refused != 0);
        try testing.expect(t.memory_closed <= 1);
    } else {
        // To close who has a handler would free nothing. An upload that is just being collected goes for what it has brought itself,
        // and who comes too late is not let in; `memory_refused` counts his datagrams.
        var away: usize = 0;
        for (&bad) |*v| away += @intFromBool(v.over());
        try testing.expectEqual(bad.len, running.load(.monotonic) + away);
        try testing.expect(t.memory_closed <= away);
        try testing.expect(t.memory_held <= o.connections.max_memory.? / 32 * 33);
    }
    for (&idle) |*v| try testing.expect(!v.over());
    for (&idle) |*v| c.leave(v);
}

const Streams = struct {
    shared: quic.endpoint.Ceiling.Shared = .{},
    own: server.Own = .{},
    soon: server.Soon = undefined,
    detached: ?http.mux.Detached = null,
    read: ?u64 = null,
    failed: bool = false,

    fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
        if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
        try rw.writeAll(": open\n\n");
        return rw.detach();
    }

    fn laid(s: *Streams) *server.Soon {
        s.soon = .{ .all = &s.shared.soon };
        return &s.soon;
    }

    fn told(ctx: ?*anyopaque, d: http.mux.Detached, _: server.DetachedEvent) void {
        const s: *Streams = @ptrCast(@alignCast(ctx));
        s.detached = d;
    }

    fn options(s: *Streams) server.Options {
        return .{ .handler = handle, .on_detached = told, .on_detached_ctx = s, .ceiling = &s.shared, .own = &s.own, .soon = s.laid() };
    }
};

fn to(comptime path: []const u8) [4]@TypeOf(harness.get[0]) {
    var f = harness.get;
    f[3].value = path;
    return f;
}

const second = std.time.ns_per_s;

test "past the allowance requests begin one at a time, all are answered, and what is open goes on" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        const old = try r.request(&to("/events"), true);
        try r.run();
        x.shared.allowance.store(0, .monotonic);
        r.auto = false;
        var ids: [6]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        const d = x.detached.?;
        try d.push(@backingInt(old), "still here");
        d.close(@backingInt(old));
        for (0..ids.len) |k| {
            try r.run();
            try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
            // It ends, and the owner is woken for the next one.
            const wakes = r.wakes.load(.monotonic);
            try testing.expect(r.tasks.one());
            if (k + 1 < ids.len) try testing.expect(r.wakes.load(.monotonic) != wakes);
        }
        try r.run();
        try testing.expect(r.seen(old).ended and std.mem.endsWith(u8, r.seen(old).body.items, "still here"));
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        r.auto = true;
        try r.empty();
    }
}

fn turnedAway(r: anytype, ids: []const harness.StreamId) usize {
    var n: usize = 0;
    for (ids) |id| n += @intFromBool((r.seen(id).reset orelse r.seen(id).failed) == @as(?u62, code.request_rejected));
    return n;
}

test "requests that wait have a quarter of the allowance: the newest go, also of those that were let in with more, and four small ones stay" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        x.shared.allowance.store(8 * mib, .monotonic);
        var ids: [12]harness.StreamId = undefined;
        for (ids[0..10]) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        // One has a handler.
        const each = r.conn.queued().waiting / 9;
        try testing.expect(each > 1000 and each < waiting_part / 8);
        try testing.expectEqual(@as(usize, 0), turnedAway(&r, ids[0..10]));
        // The rig counts nothing; more than any part of an allowance here.
        x.own.set(mib);
        x.shared.allowance.store(4 * 6 * each, .monotonic);
        try r.run();
        try testing.expectEqual(@as(usize, 0), turnedAway(&r, ids[0..7]));
        try testing.expectEqual(@as(usize, 3), turnedAway(&r, ids[7..10]));
        try testing.expectEqual(6 * each, r.conn.queued().waiting);
        try testing.expect(r.conn.queued().spare != 0);
        // One octet less is one request less, and with nothing left what fits into the part laid aside.
        x.shared.allowance.store(4 * 6 * each - 4, .monotonic);
        try r.run();
        try testing.expectEqual(5 * each, r.conn.queued().waiting);
        x.shared.allowance.store(0, .monotonic);
        try r.run();
        try testing.expectEqual(4 * each, r.conn.queued().waiting);
        try testing.expectEqual(@as(u64, 0), r.conn.queued().spare);
        // What comes now is not kept.
        for (ids[10..]) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(@as(usize, 2), turnedAway(&r, ids[10..]));
        try testing.expectEqual(4 * each, r.conn.queued().waiting);
        // Those that stayed are answered, and who asks again when there is room as well.
        x.shared.allowance.store(8 * mib, .monotonic);
        r.auto = true;
        for (ids[10..]) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        // A kernel hands streams out in an order of its own, so those that stayed need not be the first five.
        try testing.expectEqual(@as(usize, 5), turnedAway(&r, ids[0..10]));
        for (ids[0..10]) |id| if (turnedAway(&r, &.{id}) == 0) try testing.expectEqualStrings("ok", r.seen(id).body.items);
        for (ids[10..]) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try r.empty();
    }
}

test "within half of the allowance a connection has handlers beside what else it holds, however much that is" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        r.auto = false;
        // An upload, say, that is more than the allowance.
        x.own.set(3 * mib);
        x.shared.allowance.store(2 * mib, .monotonic);
        var ids: [6]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(ids.len, r.tasks.queue.items.len);
        r.auto = true;
        try r.run();
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try r.empty();
        try testing.expectEqual(@as(usize, 0), x.shared.soon.load(.monotonic));
    }
}

test "with next to nothing free one request with a long head waits all the same, above the ceiling it is rejected, and an upload waits even then" {
    inline for (harness.both) |T| for ([_]bool{ false, true }) |upload| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        x.own.set(mib);
        x.shared.allowance.store(8 * mib, .monotonic);
        const first = try r.request(&to("/ok"), true);
        try r.run();
        var fields = harness.get ++ [_]@TypeOf(harness.get[0]){.{ .name = "cookie", .value = filler[0..10_000] }};
        fields[3].value = "/ok";
        if (upload) {
            fields[0].value = "POST";
            fields[4].value = "short";
        }
        const id = try r.request(&fields, !upload);
        if (upload) try r.send(id, filler[0..12_000], true);
        try r.run();
        x.shared.allowance.store(0, .monotonic);
        try r.run();
        try testing.expectEqual(@as(usize, 0), turnedAway(&r, &.{id}));
        x.shared.over.store(true, .monotonic);
        try r.run();
        try testing.expectEqual(@as(usize, @intFromBool(!upload)), turnedAway(&r, &.{id}));
        r.auto = true;
        while (r.tasks.one()) {}
        try r.run();
        for ([_]harness.StreamId{ first, id }) |k| if (turnedAway(&r, &.{k}) == 0) try testing.expectEqualStrings("ok", r.seen(k).body.items);
        try r.empty();
    };
}

const waiting_part = quic.endpoint.Ceiling.aside;

test "a lost request gives back at once what its handler has not read, and a body that came whole stays unless we closed" {
    const Case = enum { reset, whole, ours };
    inline for (harness.both) |T| for ([_]Case{ .reset, .whole, .ours }) |case| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        var o = x.options();
        o.handler = struct {
            fn f(req: *Request, rw: *ResponseWriter) anyerror!void {
                const s: *Streams = @ptrCast(@alignCast(req.context.?));
                s.read = req.reader().discardRemaining() catch |err| {
                    s.failed = true;
                    return err;
                };
                try rw.writeAll("ok");
            }
        }.f;
        o.context = &x;
        o.stream_request = struct {
            fn f(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
                return true;
            }
        }.f;
        try r.init(.{ .options = o });
        defer r.deinit();
        r.auto = false;
        var post = harness.post;
        post[3].value = "/";
        const id = try r.request(&post, false);
        const body: [40_000]u8 = @splat('b');
        try r.send(id, &body, case != .reset);
        try r.run();
        try testing.expectEqual(@as(u64, body.len), r.conn.queued().unread);
        switch (case) {
            .reset => r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled),
            .whole => r.h.ses(.client).close(r.h.t(.client), code.no_error),
            .ours => r.conn.close(r.h.t(.server), code.excessive_load),
        }
        try r.run();
        const left = r.conn.queued().unread;
        if (case == .whole) try testing.expectEqual(@as(u64, body.len), left) else try testing.expect(left <= 4096);
        // The handler, which runs only now, is not told that a part is all of it.
        _ = r.tasks.work();
        try testing.expectEqual(case != .whole, x.failed);
        if (case == .whole) try testing.expectEqual(@as(?u64, body.len), x.read);
        try r.run();
        try testing.expectEqual(@as(u64, 0), r.conn.queued().unread);
    };
}

test "what a handler may leave and will take counts for all until it has a thread, and is given back" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        // Room for what the connection is itself and for three, each with what it may leave and what it takes for itself. And one more.
        x.shared.allowance.store(340_000, .monotonic);
        x.own.set(5000);
        r.auto = false;
        var ids: [9]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(@as(usize, 4), r.tasks.queue.items.len);
        try testing.expect(r.conn.nextDeadline().? <= r.h.now + second);
        try testing.expect(x.shared.soon.load(.monotonic) >= 4 * server.handlerOwn(4096));
        // They wait for a thread, so their second has not begun, however long that takes.
        r.h.now += 5 * second;
        try r.run();
        try testing.expectEqual(@as(usize, 4), r.tasks.queue.items.len);
        r.auto = true;
        try r.run();
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try testing.expectEqual(@as(usize, 0), x.shared.soon.load(.monotonic));
        // With nothing at all to have one begins, and the next one not before it has a thread. Nothing is said to be held, or five of
        // them would be rejected.
        x.shared.allowance.store(0, .monotonic);
        x.own.set(0);
        r.auto = false;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        for (0..3) |_| {
            try r.run();
            try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
            r.h.now += second;
        }
        // There is more again: nothing tells the connection but its own next turn.
        x.shared.allowance.store(100 * mib, .monotonic);
        try r.run();
        try testing.expectEqual(@as(usize, 8), r.tasks.queue.items.len);
        r.auto = true;
        try r.run();
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try r.empty();
    }
}

test "a handler the dispatcher does not take leaves nothing laid aside for it" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        x.shared.allowance.store(8 * mib, .monotonic);
        r.tasks.full = 1;
        _ = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(@as(u32, 1), r.tasks.refused);
        try testing.expectEqual(@as(usize, 0), x.shared.soon.load(.monotonic));
        try r.empty();
    }
}

const Late = struct {
    var go: std.atomic.Value(u32) = .init(0);
    var began: std.atomic.Value(u32) = .init(0);

    fn handle(_: *Request, rw: *ResponseWriter) anyerror!void {
        _ = began.fetchAdd(1, .release);
        while (go.load(.acquire) == 0) try h.io.sleep(.fromMilliseconds(1), .awake);
        const zeros: [10_000]u8 = @splat(0);
        for (0..10) |_| try rw.writeAll(&zeros);
    }
};

test "handlers that begin to write after their first second pass the bound by what each may leave, not by more" {
    inline for (harness.both) |T| for ([_]bool{ false, true }) |pressed| {
        Late.go.store(0, .monotonic);
        Late.began.store(0, .monotonic);
        var x: Streams = .{};
        var o = x.options();
        o.handler = Late.handle;
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = o, .threads = true });
        defer r.deinit();
        // Before the rig waits for them, also when the test fails.
        defer Late.go.store(1, .release);
        // Nothing to have: 4 KiB each. With 120,000 it is a quarter of that, and 16 KiB when half of the whole is used.
        const allowance: u64 = if (pressed) 120_000 else 0;
        const each: usize = if (pressed) server.pressed_stage else server.min_share;
        x.shared.allowance.store(allowance, .monotonic);
        x.shared.pressed.store(pressed, .monotonic);
        var ids: [8]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/late"), true);
        for (1..9) |n| {
            // Each second at least one more, and those of the seconds before do not count any more.
            try r.until(&Late.began, @intCast(n));
            r.h.now += second;
        }
        try r.until(&Late.began, 8);
        // Now all of them, and the client takes nothing.
        Late.go.store(1, .release);
        const w: harness.Watchdog = .start();
        while (true) {
            try r.within(&w);
            r.conn.gate.lock();
            defer r.conn.gate.unlock();
            var full: usize = 0;
            for (r.conn.outs.items) |out| full += @intFromBool(out.room_wanted);
            if (full == 8) break;
            std.Thread.yield() catch {};
        }
        const left = r.conn.queued().unsent;
        // What `sound` counts besides is the heads.
        try testing.expect(left > 8 * each - 100 and left <= 8 * (each + 200));
        while (r.tasks.running.load(.acquire) != 0) {
            try r.within(&w);
            _ = try r.turn();
            std.Thread.yield() catch {};
        }
        try r.run();
        for (ids) |id| try testing.expectEqual(@as(usize, 100_000), r.seen(id).body.items.len);
        try r.empty();
    };
}

test "a push longer than what may be left ready goes when nothing waits before it" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        const id = @backingInt(try r.request(&to("/events"), true));
        try r.run();
        x.shared.allowance.store(0, .monotonic);
        x.shared.pressed.store(true, .monotonic);
        const long: [40_000]u8 = @splat('e');
        const d = x.detached.?;
        try testing.expect(d.writable(id) >= long.len);
        try d.push(id, &long);
        try testing.expectError(error.WouldBlock, d.push(id, &long));
        try d.flush();
        try r.run();
        try d.push(id, &long);
        d.close(id);
        try r.run();
        try testing.expectEqual(@as(usize, 80_000 + ": open\n\n".len), r.seen(@fromBackingInt(id)).body.items.len);
        try r.empty();
    }
}

test "max_memory: idle connections until new ones are refused, then each asks for a page and gets it whole" {
    const top = 6 * mib + 170 * h.extra;
    var s: serve.Server = undefined;
    var o = options(top);
    o.connections.max = 3000;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    // More than there is room for, and what the client can have.
    const n = 256;
    const calls = try testing.allocator.alloc([2]Call, n);
    defer testing.allocator.free(calls);
    const visits = try testing.allocator.alloc(Visit, n);
    defer testing.allocator.free(visits);
    for (visits, calls) |*v, *x| {
        x.* = .{ .{ .fields = h.request("GET", "/ok") }, .{ .fields = h.request("GET", "/large") } };
        v.* = .{ .client = &c, .remote = s.address(), .calls = x[0..1], .stay = true };
    }
    defer for (visits) |*v| v.deinit();
    var came: usize = 0;
    while (came < n and s.stats().transport.memory_refused == 0) : (came += 1) {
        try c.send(&visits[came]);
        try c.until(&visits[came], {}, struct {
            fn f(_: void, v: *Visit) bool {
                return v.over() or v.calls[0].end == .whole;
            }
        }.f);
    }
    const t = s.stats();
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("idle: {d} came, {d} are in, {d} held of {d}, {d} for each\n", .{ came, t.connections, t.transport.memory_held, @as(usize, top), t.transport.memory_held / @max(1, t.connections) });
    try testing.expect(came < n and t.connections >= 150);
    // Now all at once.
    for (visits[0..came]) |*v| if (!v.over()) c.change(v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.calls = x.calls.ptr[0..2];
            x.stay = false;
        }
    }.f);
    var most: u64 = 0;
    for (visits[0..came], calls[0..came]) |*v, *x| {
        while (!v.over()) {
            most = @max(most, s.stats().transport.memory_held);
            try h.io.sleep(.fromMilliseconds(1), .awake);
        }
        if (x[0].end == .whole) try testing.expectEqual(@as(usize, large), x[1].body.items.len);
    }
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("a page of {d} octets for each of them, all at once: at most {d} seen\n", .{ large, most });
    try testing.expectEqual(@as(u64, 0), s.stats().transport.memory_closed);
}

test "a connection we closed keeps nothing of the heads that were not whole, while a handler of it stands" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        r.auto = false;
        x.shared.allowance.store(8 * mib, .monotonic);
        _ = try r.request(&to("/ok"), true);
        try r.run();
        const one = r.conn.queued().waiting;
        // A HEADERS frame of 15000 octets, of which 12000 come.
        const part = "\x01\x7a\x98".* ++ @as([12_000]u8, @splat('h'));
        for (0..4) |_| {
            const id = try r.h.t(.client).openStream(.bidi);
            try r.h.write(.client, id, &part);
        }
        try r.run();
        try testing.expect(r.conn.queued().waiting >= one + 4 * 12_000);
        r.conn.close(r.h.t(.server), code.excessive_load);
        try r.run();
        try testing.expect(r.conn.left);
        // The handler has not begun: its request, and an empty record of each of the others.
        try testing.expect(r.conn.queued().waiting <= one + 4 * 1000);
        try testing.expectEqual(@as(usize, 0), r.conn.session.held);
    }
}

test "max_memory: what a client left unread is free when it closes, while its handlers stand and its connection drains" {
    const crowd = 4;
    go_on.store(false, .release);
    defer go_on.store(true, .release);
    var o = options(16 * mib);
    o.http.max_body_bytes = mib;
    o.http.stream_request = struct {
        fn f(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
            return true;
        }
    }.f;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer go_on.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    errdefer std.debug.print("{any}\n", .{s.stats()});
    // The server's probe timeout has the client's `max_ack_delay` in it: these drain for far longer than is waited for below.
    const config: quic.connection.Config = .{ .max_ack_delay_ms = 16_000 };
    var calls: [crowd][2]Call = @splat(@splat(.{ .fields = h.request("POST", "/hold"), .upload = 400_000, .hold_end = true }));
    var visits: [crowd]Visit = undefined;
    for (&visits, &calls) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true, .config = &config };
    defer for (&visits) |*v| v.deinit();
    for (&visits) |*v| try c.send(v);
    const Seen = struct { s: *serve.Server, bound: u64 };
    try h.wait(Seen{ .s = &s, .bound = crowd * 200_000 }, struct {
        fn f(x: Seen) bool {
            const now = x.s.stats();
            return now.running == 2 * crowd and now.transport.memory_held >= x.bound;
        }
    }.f);
    const full = s.stats().transport.memory_held;
    for (&visits) |*v| c.quit(v);
    for (&visits) |*v| try c.join(v);
    // The connections, and what their handlers have for themselves.
    const kept = crowd * 100_000;
    h.wait(Seen{ .s = &s, .bound = kept }, struct {
        fn f(x: Seen) bool {
            return x.s.stats().transport.memory_held <= x.bound;
        }
    }.f) catch |err| {
        std.debug.print("full {d}, then {d}\n", .{ full, s.stats().transport.memory_held });
        return err;
    };
    const t = s.stats();
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{d} clients that closed: held {d} before, {d} after\n", .{ crowd, full, t.transport.memory_held });
    // All of them are still there.
    try testing.expectEqual(@as(@TypeOf(t.running), 2 * crowd), t.running);
    try testing.expectEqual(@as(u64, 0), t.transport.memory_closed);
}

test "max_memory: null is 1 GiB for the whole server and 64 MiB a worker at least; a number is each worker's as it is; 0 counts nothing" {
    const Connections = serve.Options.Connections;
    const gib = 1 << 30;
    for ([_]struct { workers: u16, each: u64 }{
        .{ .workers = 1, .each = gib },
        .{ .workers = 2, .each = gib / 2 },
        .{ .workers = 3, .each = gib / 3 },
        .{ .workers = 15, .each = gib / 15 },
        .{ .workers = 16, .each = 64 * mib },
        .{ .workers = 17, .each = 64 * mib },
        .{ .workers = 256, .each = 64 * mib },
    }) |case| try testing.expectEqual(case.each, (Connections{}).memory(case.workers));
    try testing.expectEqual(@as(u64, 5 * mib), (Connections{ .max_memory = 5 * mib }).memory(64));
    try testing.expectEqual(@as(u64, 2 * gib), (Connections{ .max_memory = 2 * gib }).memory(1));
    try testing.expectEqual(@as(u64, 0), (Connections{ .max_memory = 0 }).memory(1));

    // And that is what each worker of a server has.
    for ([_]struct { given: ?u64, each: u64 }{
        .{ .given = null, .each = gib / 2 },
        .{ .given = 8 * mib, .each = 8 * mib },
        .{ .given = 0, .each = 0 },
    }) |case| {
        errdefer std.debug.print("max_memory: {?d}\n", .{case.given});
        var o = h.plain(handler, null);
        o.workers = 2;
        o.connections.max_memory = case.given;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        const engine = &s.engine.user;
        for (engine.apps, engine.group.workers) |*a, *w| {
            try testing.expectEqual(case.each != 0, a.counts);
            try testing.expectEqual(case.each, if (w.e.cfg.ceiling) |x| x.octets else 0);
        }
    }

    // A bound under 1 MiB is a mistake in the units, and 1 MiB is a bound.
    for ([_]struct { given: u64, begins: bool }{
        .{ .given = 1, .begins = false },
        .{ .given = mib - 1, .begins = false },
        .{ .given = mib, .begins = true },
    }) |case| {
        errdefer std.debug.print("max_memory: {d}\n", .{case.given});
        var o = h.plain(handler, null);
        o.connections.max_memory = case.given;
        var s: serve.Server = undefined;
        if (h.begin(&s, testing.allocator, o)) |_| {
            defer s.deinit();
            try testing.expect(case.begins);
        } else |err| {
            try testing.expectEqual(error.InvalidOptions, err);
            try testing.expect(!case.begins);
        }
    }
}
