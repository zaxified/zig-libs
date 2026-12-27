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

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    if (req.method == .post) return rw.writer().print("{d}", .{try req.reader().discardRemaining()});
    var piece: [1000]u8 = undefined;
    const len: usize = if (std.mem.eql(u8, req.path, "/much")) 4_000_000 else large;
    for (0..len / piece.len) |k| {
        for (&piece, k * piece.len..) |*b, i| b.* = h.octet(i);
        try rw.writeAll(&piece);
    }
}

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
    try h.begin(&s, testing.allocator, options(top));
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

test "max_memory: bodies that are collected count for who sends them, and that one is closed" {
    var s: serve.Server = undefined;
    var o = options(8 * mib);
    o.http.max_body_bytes = 64 * mib; // of a connection
    try h.begin(&s, testing.allocator, o);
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
    errdefer for (&calls) |*x| std.debug.print("{d} {t}, ", .{ x.sent, x.end });
    try c.run(&v);
    try testing.expectEqual(@as(?@TypeOf(v.closed.?), .{ .application = code.excessive_load }), v.closed);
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
    const patience = 3;
    var o = options(4 * mib);
    o.http.write_timeout = patience * second;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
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

var hold: std.atomic.Value(bool) = .init(true);
var running: std.atomic.Value(u32) = .init(0);

/// It has the body, and waits for something else.
fn busy(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    _ = running.fetchAdd(1, .monotonic);
    defer _ = running.fetchSub(1, .monotonic);
    while (hold.load(.monotonic)) try h.io.sleep(.fromMilliseconds(5), .awake);
}

test "max_memory: what handlers hold for clients that have gone does not close those that are there" {
    hold.store(true, .monotonic);
    var o = h.plain(busy, null);
    o.connections.max_memory = 4 * mib;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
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
    for (&bad, 0..) |*v, i| {
        try c.send(v);
        for (0..200) |_| {
            if (running.load(.monotonic) > i) break;
            try h.io.sleep(.fromMilliseconds(5), .awake);
        }
        c.leave(v);
    }
    try h.io.sleep(.fromMilliseconds(700), .awake);
    // Anything that arrives has the worker look.
    var last = [_]Call{.{ .fields = h.request("GET", "/ok") }};
    var late: Visit = .{ .client = &c, .remote = s.address(), .calls = &last };
    defer late.deinit();
    try c.run(&late);
    const t = s.stats().transport;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("held {d} by {d} handlers without a client: {d} refused, {d} closed\n", .{ t.memory_held, running.load(.monotonic), t.memory_refused, t.memory_closed });
    try testing.expect(running.load(.monotonic) >= 3);
    // An upload that is just being collected may go for what it has brought itself.
    try testing.expect(t.memory_closed <= 1);
    for (&idle) |*v| try testing.expect(!v.over());
    for (&idle) |*v| c.leave(v);
}

const Streams = struct {
    shared: quic.endpoint.Ceiling.Shared = .{},
    own: std.atomic.Value(usize) = .init(0),
    detached: ?http.mux.Detached = null,

    fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
        if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
        try rw.writeAll(": open\n\n");
        return rw.detach();
    }

    fn told(ctx: ?*anyopaque, d: http.mux.Detached, _: server.DetachedEvent) void {
        const s: *Streams = @ptrCast(@alignCast(ctx));
        s.detached = d;
    }

    fn options(s: *Streams) server.Options {
        return .{ .handler = handle, .on_detached = told, .on_detached_ctx = s, .ceiling = &s.shared, .own = &s.own };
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

test "what a handler may leave counts for a second, and one that takes its time does not keep the others from beginning" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        // Four times what each may leave: with what the connection is itself there is room for three. And one more.
        x.shared.allowance.store(100_000, .monotonic);
        x.own.store(5000, .monotonic);
        r.auto = false;
        var ids: [9]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(@as(usize, 4), r.tasks.queue.items.len);
        try testing.expect(r.conn.nextDeadline().? <= r.h.now + second);
        r.h.now = r.conn.nextDeadline().?;
        try r.run();
        // As many as there may be in any case.
        try testing.expectEqual(@as(usize, 8), r.tasks.queue.items.len);
        r.auto = true;
        try r.run();
        for (ids) |id| try testing.expectEqualStrings("ok", r.seen(id).body.items);
        // With nothing at all to have one begins each second.
        x.shared.allowance.store(0, .monotonic);
        r.auto = false;
        for (&ids) |*id| id.* = try r.request(&to("/ok"), true);
        for (1..5) |n| {
            try r.run();
            try testing.expectEqual(n, r.tasks.queue.items.len);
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
        // Nothing to have: 4 KiB each. With 120,000 it is a quarter of that, and 16 KiB when half of the whole is used.
        const allowance: u64 = if (pressed) 120_000 else 0;
        const each: usize = if (pressed) server.pressed_stage else server.min_share;
        x.shared.allowance.store(allowance, .monotonic);
        x.shared.pressed.store(pressed, .monotonic);
        var ids: [8]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&to("/late"), true);
        for (1..9) |n| {
            try r.until(&Late.began, if (pressed) 1 else @intCast(n));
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
    const top = 6 * mib;
    var s: serve.Server = undefined;
    var o = options(top);
    o.connections.max = 3000;
    try h.begin(&s, testing.allocator, o);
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
