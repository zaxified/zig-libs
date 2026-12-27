// SPDX-License-Identifier: MIT

//! `Options.Connections.max_memory`: what all connections of a worker hold together, and what `ServerConnection` does when
//! little is left. The steps themselves are the endpoint's, and tested there (`quic`, `endpoint_ceiling_test.zig`).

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

/// Fits into what may be staged and held for one stream, so the handler does not wait for its client, with 20 streams either.
const large = 60_000;

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    if (req.method == .post) return rw.writer().print("{d}", .{try req.reader().discardRemaining()});
    var piece: [1000]u8 = undefined;
    for (0..large / piece.len) |k| {
        for (&piece, k * piece.len..) |*b, i| b.* = h.octet(i);
        try rw.writeAll(&piece);
    }
}

/// Its credit for all answers is a drop, so what was written stays with the server.
const stingy: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 } };

fn options(max_memory: u64) serve.Options {
    var o = h.plain(handler, null);
    o.connections.max_memory = max_memory;
    o.handlers.per_connection = 32;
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
    const top = 12 * mib;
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
    try testing.expect(t.memory_closed != 0);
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

const Streams = struct {
    level: std.atomic.Value(quic.Pressure) = .init(.easy),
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
};

fn to(comptime path: []const u8) [4]@TypeOf(harness.get[0]) {
    var f = harness.get;
    f[3].value = path;
    return f;
}

test "when nothing is left a new request is rejected so that it may be sent again, and those that are in go on" {
    inline for (harness.both) |T| {
        var x: Streams = .{};
        var r: harness.Rig(T) = undefined;
        try r.init(.{ .options = .{ .handler = Streams.handle, .on_detached = Streams.told, .on_detached_ctx = &x, .pressure = &x.level } });
        defer r.deinit();
        const old = try r.request(&to("/events"), true);
        try r.run();
        x.level.store(.full, .monotonic);
        const id = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_rejected), r.seen(id).reset);
        try testing.expectEqual(@as(u64, 1), r.conn.requests());
        const d = x.detached.?;
        try d.push(@backingInt(old), "still here");
        d.close(@backingInt(old));
        try r.run();
        try testing.expect(r.seen(old).ended and std.mem.endsWith(u8, r.seen(old).body.items, "still here"));
        x.level.store(.easy, .monotonic);
        const again = try r.request(&to("/ok"), true);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(again).body.items);
        try r.empty();
    }
}
