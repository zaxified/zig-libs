// SPDX-License-Identifier: MIT

//! What a request costs the server, beside the same handlers over HTTP/2. Both without a network,
//! cryptography or threads: HTTP/3 over the test transport that has every capability, handlers run
//! from a queue between two turns; HTTP/2 from octets in memory into memory, handlers on the
//! connection's own task. Only the server's time counts, with the transport's work of its side.
//! Skipped unless `HTTP3_SERVER_BENCH=<n>` asks for n requests of every kind; build ReleaseFast.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const harness = @import("server_harness.zig");
const h2 = http.h2;
const Rig = harness.Rig;
const T = harness.both[0];
const field = harness.field;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

const Kind = enum { get, post, large, push };
/// Requests on their way at a time, and in one read of the HTTP/2 server.
const batch = 16;
const pushes_each = 64;
const event = "data: " ++ @as([92]u8, @splat('e')) ++ "\n\n";

const large_body: [64 * 1024]u8 = @splat('l');

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (req.method == .post) {
        const n = try req.reader().discardRemaining();
        try rw.setHeader("content-type", "text/plain");
        return rw.writer().print("{d}", .{n});
    }
    if (std.mem.eql(u8, req.path, "/large")) return rw.writeAll(&large_body);
    if (std.mem.eql(u8, req.path, "/push")) {
        try rw.setHeader("content-type", "text/event-stream");
        try rw.writeAll(": open\n\n");
        return rw.detach();
    }
    try rw.setHeader("content-type", "text/plain");
    try rw.setHeader("cache-control", "no-store");
    return rw.writeAll("Hello, World!");
}

fn head(comptime kind: Kind) [6]harness.Field {
    return .{
        field(":method", if (kind == .post) "POST" else "GET"),
        field(":scheme", "https"),
        field(":authority", "a.example"),
        field(":path", switch (kind) {
            .get => "/",
            .post => "/up",
            .large => "/large",
            .push => "/push",
        }),
        field("accept", "*/*"),
        field("user-agent", "bench"),
    };
}

fn clock() u64 {
    return @intCast(std.Io.Clock.awake.now(testing.io).nanoseconds);
}

const Cost = struct { ns: f64, allocs: f64, octets: usize };

fn overH3(comptime kind: Kind, total: usize) !Cost {
    // The transport's work counts, but not the checks of `testing.allocator`. Blocks apart: a send
    // buffer of `quic` takes two chunks that touch for one.
    var spread: Allocs = .{ .inner = std.heap.smp_allocator, .apart = 64 };
    const rest = spread.allocator();
    var counted: Allocs = .{ .inner = std.heap.smp_allocator };
    var streams: Pushed = .{};
    var r: Rig(T) = undefined;
    try r.init(.{
        // The handlers run on this thread: they must never wait.
        .options = .{ .handler = handler, .max_staged_stream = 1 << 20, .max_staged = 32 << 20, .max_requests = std.math.maxInt(u32), .on_detached = Pushed.on, .on_detached_ctx = &streams },
        .gpa = counted.allocator(),
        .rest_gpa = rest,
        .config = .{ .stream_buffer = 256 * 1024, .connection_buffer = 8 << 20 },
        .max_handlers = batch,
    });
    defer r.deinit();
    r.auto = false;
    r.h.end(.client).read = true;
    var ns: u64 = 0;
    var octets: usize = 0;
    var pushes: usize = 0;
    var done: usize = 0;
    var warm = true;
    const up: [1024]u8 = @splat('u');
    while (done < total or warm) {
        if (warm and done >= batch * 4) {
            warm = false;
            done = 0;
            ns = 0;
            counted.count = 0;
        }
        var ids: [batch]harness.StreamId = undefined;
        for (&ids) |*id| {
            id.* = try r.request(&head(kind), kind != .post);
            if (kind == .post) try r.send(id.*, &up, true);
        }
        var over: usize = 0;
        while (over < batch) {
            _ = try r.h.turn();
            const start = clock();
            while (r.drive() == .again) {}
            if (r.tasks.work()) while (r.drive() == .again) {};
            if (kind == .push) if (streams.pushOne()) {
                pushes += 1;
                while (r.drive() == .again) {}
            };
            ns += clock() - start;
            over = 0;
            for (ids) |id| over += @intFromBool(r.seen(id).ended);
        }
        for (ids) |id| {
            octets = r.seen(id).body.items.len;
            // The harness keeps what it saw; a bench of a million has no room for it.
            var x = r.h.end(.client).streams.fetchSwapRemove(id).?.value;
            x.fields.deinit(rest);
            x.body.deinit(rest);
        }
        done += batch;
    }
    const units: f64 = @floatFromInt(if (kind == .push) done * pushes_each else done);
    return .{ .ns = @as(f64, @floatFromInt(ns)) / units, .allocs = @as(f64, @floatFromInt(counted.count)) / units, .octets = octets };
}

/// The responses that wait for events: each gets `pushes_each`, one in every turn.
const Pushed = struct {
    handle: ?http.mux.Detached = null,
    open: [batch]?u62 = @splat(null),
    left: usize = 0,

    fn on(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const p: *Pushed = @ptrCast(@alignCast(ctx));
        p.handle = d;
        switch (e) {
            .open => |id| for (&p.open) |*o| if (o.* == null) {
                o.* = id;
                p.left = pushes_each;
                return;
            },
            .gone => |id| for (&p.open) |*o| if (o.* == id) {
                o.* = null;
            },
        }
    }

    fn pushOne(p: *Pushed) bool {
        const d = p.handle orelse return false;
        for (p.open) |o| if (o == null) return false;
        if (p.left == 0) return false;
        p.left -= 1;
        for (p.open) |o| {
            d.push(o.?, event) catch return false;
            if (p.left == 0) d.close(o.?);
        }
        d.flush() catch {};
        return true;
    }
};

/// Hands `octets` out in the pieces that end at `cuts`.
const Pieces = struct {
    octets: []const u8,
    cuts: []const usize,
    at: usize = 0,
    next: usize = 0,
    started: u64 = 0,
    interface: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *Pieces = @fieldParentPtr("interface", r);
        if (p.next == p.cuts.len) return error.EndOfStream;
        const n = limit.minInt(p.cuts[p.next] - p.at);
        try w.writeAll(p.octets[p.at..][0..n]);
        p.at += n;
        if (p.at == p.cuts[p.next]) p.next += 1;
        return n;
    }
};

const Idle = struct {
    left: usize = 0,
    ids: [batch]u62 = undefined,

    /// Pushes to the streams of the last batch: they are the ids `req` counted.
    fn on(ctx: ?*anyopaque, d: http.mux.Detached) http.mux.IdleVerdict {
        const x: *Idle = @ptrCast(@alignCast(ctx));
        while (d.takeClosed()) |_| {}
        if (d.count() < batch) return .proceed;
        for (0..pushes_each) |_| {
            for (x.ids) |id| d.push(id, event) catch return .close;
            d.flush() catch return .close;
        }
        for (&x.ids) |*id| {
            d.close(id.*);
            id.* += 2 * batch;
        }
        d.flush() catch return .close;
        return .proceed;
    }
};

fn overH2(comptime kind: Kind, total: usize) !Cost {
    const gpa = std.heap.smp_allocator;
    var peer: h2.Connection = .init(gpa, .client, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer peer.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var cuts: std.ArrayList(usize) = .empty;
    defer cuts.deinit(gpa);
    try peer.sendPreface(&wire);
    try peer.sendWindowUpdate(&wire, 0, 1 << 30);
    const up: [1024]u8 = @splat('u');
    const f = head(kind);
    var fields: [f.len]http.hpack.Field = undefined;
    for (&fields, f) |*a, b| a.* = .{ .name = b.name, .value = b.value };
    var asked: usize = 0;
    while (asked < total) : (asked += batch) {
        for (0..batch) |_| {
            const id = try peer.startStream(&wire, &fields, kind != .post);
            if (kind == .post) try h2.encodeData(gpa, &wire, id, &up, .{ .end_stream = true });
        }
        try cuts.append(gpa, wire.items.len);
    }
    var counted: Allocs = .{ .inner = gpa };
    var idle: Idle = .{};
    for (&idle.ids, 0..) |*id, i| id.* = @intCast(1 + 2 * i);
    const buffer = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(buffer);
    var in: Pieces = .{ .octets = wire.items, .cuts = cuts.items, .interface = .{ .vtable = &.{ .stream = Pieces.stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    const out_buffer = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(out_buffer);
    var out: std.Io.Writer.Discarding = .init(out_buffer);
    const start = clock();
    http.h2_server.serve(counted.allocator(), .{
        .handler = handler,
        .limits = .{ .max_streams_per_connection = std.math.maxInt(u32) },
        .on_detached_idle = if (kind == .push) Idle.on else null,
        .on_detached_idle_ctx = &idle,
    }, &in.interface, &out.writer);
    const ns = clock() - start;
    const units: f64 = @floatFromInt(if (kind == .push) asked * pushes_each else asked);
    return .{ .ns = @as(f64, @floatFromInt(ns)) / units, .allocs = @as(f64, @floatFromInt(counted.count)) / units, .octets = @intCast(out.fullCount() / asked) };
}

const Allocs = struct {
    inner: std.mem.Allocator,
    count: usize = 0,
    /// Octets left unused behind every block.
    apart: usize = 0,

    fn allocator(c: *Allocs) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(p: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Allocs = @ptrCast(@alignCast(p));
        c.count += 1;
        return c.inner.rawAlloc(n + c.apart, a, ra);
    }
    fn resize(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Allocs = @ptrCast(@alignCast(p));
        return c.inner.rawResize(m.ptr[0 .. m.len + c.apart], a, n + c.apart, ra);
    }
    fn remap(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Allocs = @ptrCast(@alignCast(p));
        return c.inner.rawRemap(m.ptr[0 .. m.len + c.apart], a, n + c.apart, ra);
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Allocs = @ptrCast(@alignCast(p));
        c.inner.rawFree(m.ptr[0 .. m.len + c.apart], a, ra);
    }
};

test "bench: the server beside HTTP/2 (HTTP3_SERVER_BENCH=requests)" {
    const text = testing.environ.getPosix("HTTP3_SERVER_BENCH") orelse {
        // The code has to run all the same.
        inline for (.{ .get, .post, .large, .push }) |k| {
            const a = try overH3(k, batch);
            const b = try overH2(k, batch);
            try testing.expect(a.octets > 0 and b.octets > 0);
        }
        return;
    };
    const total = try std.fmt.parseInt(usize, text, 10);
    // The best of five, the two in turn.
    inline for (.{ .get, .post, .large, .push }) |k| {
        var best: [2]Cost = @splat(.{ .ns = std.math.inf(f64), .allocs = 0, .octets = 0 });
        const n = if (k == .large or k == .push) total / 16 else total;
        for (0..5) |_| {
            for ([_]Cost{ try overH3(k, n), try overH2(k, n) }, &best) |c, *b| if (c.ns < b.ns) {
                b.* = c;
            };
        }
        std.debug.print("server bench {t}: h3 {d:.0} ns, {d:.2} allocs; h2 {d:.0} ns, {d:.2} allocs; h3/h2 {d:.2}\n", .{ @as(Kind, k), best[0].ns, best[0].allocs, best[1].ns, best[1].allocs, best[0].ns / best[1].ns });
    }
}
