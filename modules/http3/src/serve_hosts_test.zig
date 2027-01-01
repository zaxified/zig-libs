// SPDX-License-Identifier: MIT

//! What one host may have of a `Server`: `Connections.per_address` and `Handlers.per_address`, with clients of two
//! addresses of the loopback network.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const http = @import("http");
const serve = @import("serve.zig");
const code = @import("error_code.zig");
const host_share = @import("host_share.zig");
const h = @import("serve_harness.zig");
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const io = h.io;

/// A server with one worker, and a client at each of two hosts.
const Site = struct {
    s: serve.Server = undefined,
    near: Client = undefined,
    far: Client = undefined,
    entered: std.atomic.Value(u32) = .init(0),
    /// Handlers of "/slow" go on.
    open: std.atomic.Value(bool) = .init(false),

    fn init(x: *Site, tweak: anytype) !void {
        x.* = .{};
        var o = h.plain(handler, x);
        tweak.f(&o);
        try h.begin(&x.s, testing.allocator, o);
        errdefer x.s.deinit();
        try x.near.init(o.address);
        errdefer x.near.deinit();
        // All of 127.0.0.0/8 is this machine, where the system says so.
        x.far.init(try .parse("127.0.0.2", 0)) catch |err| return switch (err) {
            error.AddressUnavailable => testkit.loopbackSkip("no second loopback address here: {t}", .{err}),
            else => err,
        };
    }

    fn deinit(x: *Site) void {
        x.open.store(true, .release);
        x.far.deinit();
        x.near.deinit();
        x.s.deinit();
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const x: *Site = @ptrCast(@alignCast(req.context.?));
        _ = x.entered.fetchAdd(1, .release);
        if (std.mem.eql(u8, req.path, "/slow")) {
            while (!x.open.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        }
        try rw.writeAll("hello");
    }

    fn visit(x: *Site, client: *Client, calls: []Call) Visit {
        return .{ .client = client, .remote = x.s.address(), .calls = calls, .stay = true };
    }

    fn enteredIs(x: *Site, n: u32) !void {
        const Want = struct { x: *Site, n: u32 };
        try h.wait(Want{ .x = x, .n = n }, struct {
            fn f(w: Want) bool {
                return w.x.entered.load(.acquire) >= w.n;
            }
        }.f);
        try testing.expectEqual(n, x.entered.load(.acquire));
    }

    fn connectionsAre(x: *Site, n: u64) !void {
        const Want = struct { x: *Site, n: u64 };
        try h.wait(Want{ .x = x, .n = n }, struct {
            fn f(w: Want) bool {
                return w.x.s.stats().connections == w.n;
            }
        }.f);
    }

    /// No handler runs or waits for a thread, and none of them is counted for anybody any more.
    fn nothingCounted(x: *Site) !void {
        try h.wait(x, struct {
            fn f(y: *Site) bool {
                const stats = y.s.stats();
                return stats.running == 0 and stats.waiting == 0;
            }
        }.f);
        const shares = &x.s.shares.?;
        try testing.expectEqual(@as(u32, 0), shares.unplaced.load(.acquire));
        for (&shares.rows) |*row| for (row) |*n| try testing.expectEqual(@as(u32, 0), n.load(.acquire));
    }
};

fn answered(_: void, v: *Visit) bool {
    for (v.calls) |*c| if (c.end == .open) return false;
    return true;
}

fn hello() [1]Call {
    return .{.{ .fields = h.request("GET", "/hello") }};
}

fn slow(comptime n: usize) [n]Call {
    return @splat(.{ .fields = h.request("GET", "/slow") });
}

test "connections.per_address: a host has so many connections at a worker; one more is closed at the end of its handshake, before a request of it is taken; another host comes in, and a place that is given back is one more" {
    const Two = struct {
        fn f(o: *serve.Options) void {
            o.connections.per_address = 2;
        }
    };
    var x: Site = undefined;
    try x.init(Two);
    defer x.deinit();
    var calls: [5][1]Call = @splat(hello());
    var visits: [5]Visit = undefined;
    for (&visits, &calls) |*v, *c| v.* = x.visit(&x.near, c);
    defer for (&visits) |*v| v.deinit();
    visits[3].client = &x.far;

    for (visits[0..2], calls[0..2]) |*v, *c| {
        try x.near.send(v);
        try x.near.until(v, {}, answered);
        try c[0].status("200");
    }
    try testing.expectEqual(@as(u64, 0), x.s.stats().refused_address);

    try x.near.run(&visits[2]);
    try testing.expectEqual(code.excessive_load, visits[2].closed.?.application);
    try testing.expect(calls[2][0].end != .whole);
    try testing.expectEqual(@as(u32, 2), x.entered.load(.acquire));
    try testing.expectEqual(@as(u64, 1), x.s.stats().refused_address);
    try x.connectionsAre(2);

    // The other host is not counted with it.
    try x.far.send(&visits[3]);
    try x.far.until(&visits[3], {}, answered);
    try calls[3][0].status("200");

    x.near.leave(&visits[0]);
    try x.near.join(&visits[0]);
    try x.connectionsAre(2);
    try x.near.send(&visits[4]);
    try x.near.until(&visits[4], {}, answered);
    try calls[4][0].status("200");
    try testing.expectEqual(@as(u64, 1), x.s.stats().refused_address);
    try testing.expectEqual(@as(u32, 4), x.entered.load(.acquire));

    // What is left of the table at the end is asserted by the engine's `deinit`.
    for ([_]usize{ 1, 3, 4 }) |i| visits[i].client.leave(&visits[i]);
    for ([_]usize{ 1, 3, 4 }) |i| try visits[i].client.join(&visits[i]);
}

test "connections.per_address: null is a quarter of `max`, and 0 is no bound" {
    const Case = struct {
        per_address: ?u32,
        third: bool,

        fn f(case: @This(), o: *serve.Options) void {
            o.connections.max = 8;
            o.connections.per_address = case.per_address;
        }
    };
    for ([_]Case{ .{ .per_address = null, .third = false }, .{ .per_address = 0, .third = true } }) |case| {
        errdefer std.debug.print("per_address: {?d}\n", .{case.per_address});
        var x: Site = undefined;
        try x.init(case);
        defer x.deinit();
        var calls: [3][1]Call = @splat(hello());
        var visits: [3]Visit = undefined;
        for (&visits, &calls) |*v, *c| v.* = x.visit(&x.near, c);
        defer for (&visits) |*v| v.deinit();
        for (visits[0..2]) |*v| {
            try x.near.send(v);
            try x.near.until(v, {}, answered);
        }
        if (case.third) {
            try x.near.send(&visits[2]);
            try x.near.until(&visits[2], {}, answered);
            try calls[2][0].status("200");
        } else {
            try x.near.run(&visits[2]);
            try testing.expectEqual(code.excessive_load, visits[2].closed.?.application);
        }
        try testing.expectEqual(@as(u64, @intFromBool(!case.third)), x.s.stats().refused_address);
    }
}

/// Counts who is asked, and lets everybody in.
const Door = struct {
    asked: std.atomic.Value(u32) = .init(0),
    asked_proved: std.atomic.Value(u32) = .init(0),
    told: std.atomic.Value(u32) = .init(0),
    gone: std.atomic.Value(u32) = .init(0),
    /// A Retry for everybody: the address is proved when `admit` is asked.
    retry: bool,

    fn f(d: *Door, o: *serve.Options) void {
        o.connections.per_address = 1;
        if (d.retry) o.address_check.retry_from = 0;
        o.admission = .{ .ctx = d, .admit = admit, .proved = proved, .gone = goneFn };
    }

    fn admit(ctx: ?*anyopaque, _: usize, client: *const serve.Admission.Client) serve.Admission.Verdict {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        _ = d.asked.fetchAdd(1, .release);
        if (client.proved) _ = d.asked_proved.fetchAdd(1, .release);
        return .{ .accept = .{ .token = d } };
    }

    fn proved(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client, _: *?*anyopaque) bool {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        _ = d.told.fetchAdd(1, .release);
        return true;
    }

    fn goneFn(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        std.debug.assert(token == @as(?*anyopaque, d));
        _ = d.gone.fetchAdd(1, .release);
    }

    fn goneIs(d: *Door, n: u32) !void {
        const Want = struct { d: *Door, n: u32 };
        try h.wait(Want{ .d = d, .n = n }, struct {
            fn f(w: Want) bool {
                return w.d.gone.load(.acquire) >= w.n;
            }
        }.f);
        try testing.expectEqual(n, d.gone.load(.acquire));
    }
};

test "connections.per_address with `admission`: a host at its bound that proved its address with its first packet is refused and nobody is asked; one that proves it by its handshake was let in, is not told of, and is given back" {
    for ([_]bool{ true, false }) |retry| {
        errdefer std.debug.print("retry: {}\n", .{retry});
        var door: Door = .{ .retry = retry };
        var x: Site = undefined;
        try x.init(&door);
        defer x.deinit();
        var calls: [2][1]Call = @splat(hello());
        var visits: [2]Visit = undefined;
        for (&visits, &calls) |*v, *c| v.* = x.visit(&x.near, c);
        defer for (&visits) |*v| v.deinit();

        try x.near.send(&visits[0]);
        try x.near.until(&visits[0], {}, answered);
        try calls[0][0].status("200");
        try testing.expectEqual(@as(u32, 1), door.asked.load(.acquire));
        try testing.expectEqual(@as(u32, @intFromBool(retry)), door.asked_proved.load(.acquire));
        // Told only of an address it was not told of in `admit`.
        try testing.expectEqual(@as(u32, @intFromBool(!retry)), door.told.load(.acquire));

        try x.near.run(&visits[1]);
        try testing.expect(calls[1][0].end != .whole);
        try testing.expectEqual(@as(u32, 1), x.entered.load(.acquire));
        // Each datagram of a first flight is refused for itself, and this one has two: the key share is large.
        const refused = x.s.stats().refused_address;
        try testing.expect(if (retry) refused >= 1 and refused <= 2 else refused == 1);
        if (retry) {
            // CONNECTION_REFUSED (RFC 9000 section 20.1), and the door never heard of it.
            try testing.expectEqual(@as(u62, 2), visits[1].closed.?.transport);
            try testing.expectEqual(@as(u32, 1), door.asked.load(.acquire));
            try testing.expectEqual(@as(u32, 0), door.gone.load(.acquire));
        } else {
            try testing.expectEqual(code.excessive_load, visits[1].closed.?.application);
            try testing.expectEqual(@as(u32, 2), door.asked.load(.acquire));
            try testing.expectEqual(@as(u32, 1), door.told.load(.acquire));
            try door.goneIs(1);
        }

        x.near.leave(&visits[0]);
        try x.near.join(&visits[0]);
        try door.goneIs(if (retry) 1 else 2);
    }
}

test "handlers.per_address: the handlers of one host at once, of all its connections; one more request is rejected and may be sent again, another host has its own, and each end gives one back" {
    const Three = struct {
        fn f(o: *serve.Options) void {
            o.handlers.per_address = 3;
            o.handlers.per_connection = 2;
        }
    };
    var x: Site = undefined;
    try x.init(Three);
    defer x.deinit();
    var calls: [3][2]Call = @splat(slow(2));
    var visits: [3]Visit = undefined;
    for (&visits, &calls) |*v, *c| v.* = x.visit(&x.near, c);
    defer for (&visits) |*v| v.deinit();
    visits[2].client = &x.far;

    try x.near.send(&visits[0]);
    try x.enteredIs(2);
    // The third handler of the host begins, and the fourth request is told what a full pool says.
    try x.near.send(&visits[1]);
    try x.near.until(&visits[1], {}, struct {
        fn f(_: void, v: *Visit) bool {
            return v.calls[0].end != .open or v.calls[1].end != .open;
        }
    }.f);
    try x.enteredIs(3);
    {
        x.near.lock.lockUncancelable(io);
        defer x.near.lock.unlock(io);
        const rejected: usize = if (calls[1][0].end == .open) 1 else 0;
        try testing.expectEqual(Call.End.reset, calls[1][rejected].end);
        try testing.expectEqual(code.request_rejected, calls[1][rejected].code);
        try testing.expectEqual(Call.End.open, calls[1][1 - rejected].end);
    }
    var stats = x.s.stats();
    try testing.expectEqual(@as(u64, 1), stats.rejected_address);
    try testing.expectEqual(@as(u64, 1), stats.rejected);
    try testing.expectEqual(@as(u64, 3), stats.requests);

    try x.far.send(&visits[2]);
    try x.enteredIs(5);
    try testing.expectEqual(@as(u64, 1), x.s.stats().rejected_address);

    x.open.store(true, .release);
    for (&visits) |*v| try v.client.until(v, {}, answered);
    for ([_]usize{ 0, 2 }) |i| for (&calls[i]) |*c| try c.status("200");
    try x.nothingCounted();

    // And the host is served as before.
    var again = slow(2);
    var more = x.visit(&x.near, &again);
    defer more.deinit();
    try x.near.send(&more);
    try x.near.until(&more, {}, answered);
    for (&again) |*c| try c.status("200");
    stats = x.s.stats();
    try testing.expectEqual(@as(u64, 1), stats.rejected_address);
    try testing.expectEqual(@as(u64, 1), stats.rejected);
    try x.nothingCounted();
}

test "handlers.per_address: a connection alone has no more handlers at once than its host may, and its other requests wait and are not rejected" {
    const Three = struct {
        fn f(o: *serve.Options) void {
            o.handlers.per_address = 3;
        }
    };
    var x: Site = undefined;
    try x.init(Three);
    defer x.deinit();
    var calls = slow(5);
    var v = x.visit(&x.near, &calls);
    defer v.deinit();
    try x.near.send(&v);
    try x.enteredIs(3);
    // Long enough for a fourth to begin if it could.
    try io.sleep(.fromMilliseconds(50), .awake);
    try testing.expectEqual(@as(u32, 3), x.entered.load(.acquire));
    x.open.store(true, .release);
    try x.near.until(&v, {}, answered);
    for (&calls) |*c| try c.status("200");
    const stats = x.s.stats();
    try testing.expectEqual(@as(u64, 0), stats.rejected);
    try testing.expectEqual(@as(u64, 0), stats.rejected_address);
    try testing.expectEqual(@as(u64, 5), stats.requests);
    try x.nothingCounted();
}

test "per_address: what null is, and where there is no share of handlers" {
    const Case = struct {
        threads: u16 = 8,
        handlers: ?u32 = null,
        max: u32 = 256,
        connections: ?u32 = null,
        dispatcher: bool = false,
        /// What a host may have then; 0: nothing is counted.
        share: u32,
        bound: u32,

        fn f(case: @This(), o: *serve.Options) void {
            o.handlers.threads = case.threads;
            o.handlers.per_address = case.handlers;
            o.connections.max = case.max;
            o.connections.per_address = case.connections;
            if (case.dispatcher) o.http.dispatcher = .{ .spawn = never };
        }

        fn never(_: ?*anyopaque, _: http.mux.Task) bool {
            return false;
        }
    };
    for ([_]Case{
        .{ .share = 6, .bound = 64 },
        .{ .threads = 32, .max = 10_000, .share = 24, .bound = 2500 },
        // One at least, and one thread at least for the others where there are two.
        .{ .threads = 1, .max = 3, .share = 1, .bound = 1 },
        .{ .threads = 2, .max = 4, .share = 1, .bound = 1 },
        .{ .threads = 3, .max = 7, .share = 2, .bound = 1 },
        .{ .threads = 7, .max = 9, .share = 6, .bound = 2 },
        .{ .handlers = 5, .connections = 9, .share = 5, .bound = 9 },
        .{ .handlers = 0, .connections = 0, .share = 0, .bound = 0 },
        // The caller's handlers hold no thread of ours.
        .{ .dispatcher = true, .handlers = 5, .share = 0, .bound = 64 },
    }) |case| {
        errdefer std.debug.print("case: {any}\n", .{case});
        var x: Site = undefined;
        try x.init(case);
        defer x.deinit();
        try testing.expectEqual(case.share, if (x.s.shares) |s| s.most else 0);
        try testing.expectEqual(case.share != 0, x.s.engine.user.apps[0].shares != null);
        try testing.expectEqual(case.bound, x.s.engine.user.apps[0].hosts.most);
    }
}
