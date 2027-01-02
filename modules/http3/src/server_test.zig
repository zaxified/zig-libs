// SPDX-License-Identifier: MIT

//! `ServerConnection`: what a client sees, over both test transports.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const Rig = harness.Rig;
const both = harness.both;
const field = harness.field;
const get = harness.get;
const post = harness.post;
const second = harness.second;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

/// What handlers of a test share with it.
const Probe = struct {
    entered: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),
    errors: std.atomic.Value(u32) = .init(0),
    go: std.atomic.Value(bool) = .init(false),
    early: std.atomic.Value(u32) = .init(0),

    fn of(req: *Request) *Probe {
        return @ptrCast(@alignCast(req.context.?));
    }

    fn onError(ctx: ?*anyopaque, _: http.Server.ErrorKind, _: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        _ = p.errors.fetchAdd(1, .monotonic);
    }

    fn options(p: *Probe, handler: http.Server.Handler) server.Options {
        return .{ .handler = handler, .context = p, .on_error = onError, .on_error_ctx = p };
    }
};

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

/// Answers by path.
fn site(req: *Request, rw: *ResponseWriter) anyerror!void {
    const p = Probe.of(req);
    _ = p.entered.fetchAdd(1, .monotonic);
    harness.late();
    defer _ = p.left.fetchAdd(1, .release);
    if (req.early_data) _ = p.early.fetchAdd(1, .monotonic);
    if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("x-name", " v\t");
        return rw.writeAll("hello");
    }
    if (std.mem.eql(u8, req.path, "/up")) {
        var body: [100_000]u8 = undefined;
        const n = req.reader().readSliceShort(&body) catch |err| {
            _ = p.failed.fetchAdd(1, .monotonic);
            return err;
        };
        return rw.writeAll(body[0..n]);
    }
    if (std.mem.eql(u8, req.path, "/big")) {
        for (0..200) |i| {
            const line: [1000]u8 = @splat(@as(u8, @intCast('a' + i % 26)));
            rw.writeAll(&line) catch |err| {
                _ = p.failed.fetchAdd(1, .monotonic);
                return err;
            };
        }
        return;
    }
    if (std.mem.eql(u8, req.path, "/close")) {
        try rw.setHeader("connection", "close");
        return rw.writeAll("bye");
    }
    rw.setStatus(404);
}

fn path(comptime p: []const u8) [4]@TypeOf(get[0]) {
    var f = get;
    f[3].value = p;
    return f;
}

test "one function is the hook for responses left open over HTTP/2 and HTTP/3" {
    const hook = struct {
        fn f(_: ?*anyopaque, _: http.mux.Detached, _: http.mux.DetachedEvent) void {}
    }.f;
    const h2: http.h2_server.Options = .{ .handler = site, .on_detached = hook };
    const h3: server.Options = .{ .handler = site, .on_detached = hook };
    try testing.expectEqual(h2.on_detached, h3.on_detached);
}

test "a dispatcher is not optional" {
    const C = server.ServerConnection(both[0]);
    var c: C = undefined;
    try testing.expectError(error.DispatcherRequired, c.init(testing.allocator, .{ .handler = site }));
    var tasks: harness.Tasks = .{ .gpa = testing.allocator };
    var d = tasks.dispatcher();
    d.max_concurrent_handlers = 0;
    try testing.expectError(error.DispatcherRequired, c.init(testing.allocator, .{ .handler = site, .dispatcher = d }));
}

test "a request and its answer" {
    inline for (both) |T| for (0..20) |seed| {
        var p: Probe = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(site), .seed = seed });
        defer r.deinit();
        const a = try r.request(&path("/hello"), true);
        const b = try r.request(&post, false);
        try r.send(b, "one two three", true);
        const c = try r.request(&path("/none"), true);
        try r.run();
        try testing.expectEqualStrings(":status: 200\nx-name: v\ncontent-length: 5\n", r.seen(a).fields.items);
        try testing.expectEqualStrings("hello", r.seen(a).body.items);
        try testing.expect(r.seen(a).ended);
        try testing.expectEqualStrings("one two three", r.seen(b).body.items);
        try testing.expect(r.seen(b).ended);
        try testing.expectEqualStrings(":status: 404\ncontent-length: 0\n", r.seen(c).fields.items);
        try testing.expectEqual(@as(u64, 3), r.conn.requests());
        try testing.expectEqual(@as(u32, 0), p.errors.load(.monotonic));
        try r.empty();
    };
}

test "a response larger than every buffer, on a thread that has to wait" {
    inline for (both) |T| for ([_]?std.Io{ null, testing.io }) |io| {
        var p: Probe = .{};
        var r: Rig(T) = undefined;
        var o = p.options(site);
        o.max_staged_stream = 5000;
        try r.init(.{ .options = o, .threads = true, .io = io, .config = .{ .stream_buffer = 3000 } });
        defer r.deinit();
        const a = try r.request(&path("/big"), true);
        const b = try r.request(&path("/big"), true);
        const c = try r.request(&path("/hello"), true);
        try r.run();
        for ([_]harness.StreamId{ a, b }) |id| {
            const s = r.seen(id);
            try testing.expect(s.ended);
            try testing.expectEqual(@as(usize, 200_000), s.body.items.len);
            for (s.body.items, 0..) |x, i| try testing.expectEqual(@as(u8, @intCast('a' + (i / 1000) % 26)), x);
        }
        try testing.expectEqualStrings("hello", r.seen(c).body.items);
        try r.empty();
    };
}

test "a body the handler reads as it comes" {
    inline for (both) |T| for ([_]?std.Io{ null, testing.io }) |io| {
        var p: Probe = .{};
        var r: Rig(T) = undefined;
        var o = p.options(site);
        o.stream_request = always;
        o.max_unread_stream = 3000;
        try r.init(.{ .options = o, .threads = true, .io = io });
        defer r.deinit();
        var body: [50_000]u8 = undefined;
        for (&body, 0..) |*x, i| x.* = @truncate(i *% 31);
        const a = try r.request(&post, false);
        try r.send(a, &body, true);
        try r.run();
        try testing.expectEqualSlices(u8, &body, r.seen(a).body.items);
        try testing.expect(r.seen(a).ended);
        try r.empty();
    };
}
