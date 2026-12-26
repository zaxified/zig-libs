// SPDX-License-Identifier: MIT

//! `ServerConnection`: what it holds, with many streams that go nowhere and with none.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const testkit = @import("testkit");
const server = @import("server.zig");
const code = @import("error_code.zig");
const bound = @import("session_bound_test.zig");
const harness = @import("server_harness.zig");
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const both = harness.both;
const field = harness.field;
const get = harness.get;
const post = harness.post;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

/// More than one stream can put anywhere while nobody reads: 32 KiB staged, the 16 KiB of a socket it
/// may have alone, 2 KiB at the client, two buffers of 4 KiB in `http.mux`.
const answer = 100_000;

const Shared = struct {
    go: std.atomic.Value(bool) = .init(false),
    entered: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),
    opened: std.ArrayList(u62) = .empty,
    gone: u32 = 0,
    streams: ?http.mux.Detached = null,

    fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const s: *Shared = @ptrCast(@alignCast(ctx));
        s.streams = d;
        switch (e) {
            .open => |id| s.opened.append(testing.allocator, id) catch @panic("memory"),
            .gone => s.gone += 1,
            .room => {},
        }
    }
};

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

const secret = "SECRET-MARKER-of-a-session";

/// GET: 50 000 octets, or by path. POST: waits for `go`, then says how much came.
fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const s: *Shared = @ptrCast(@alignCast(req.context.?));
    _ = s.entered.fetchAdd(1, .release);
    harness.late();
    defer _ = s.left.fetchAdd(1, .release);
    if (req.method == .post) {
        while (!s.go.load(.acquire)) std.Thread.yield() catch {};
        const n = try req.reader().discardRemaining();
        return rw.writer().print("{d}", .{n});
    }
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    if (std.mem.eql(u8, req.path, "/events")) {
        try rw.writeAll(": open\n\n"); // without an octet there is no head to stay behind
        return rw.detach();
    }
    const x: [1000]u8 = @splat('x');
    errdefer _ = s.failed.fetchAdd(1, .release);
    for (0..answer / x.len) |_| try rw.writeAll(&x);
}

fn to(comptime p: []const u8) [4]@TypeOf(get[0]) {
    var f = get;
    f[3].value = p;
    return f;
}

test "answers nobody takes: a share for every stream, and no more than that above the bound" {
    inline for (both) |T| {
        const many = 40;
        const most = 64 * 1024;
        var s: Shared = .{};
        var r: Rig(T) = undefined;
        try r.init(.{
            .options = .{ .handler = handler, .context = &s, .max_staged = most, .max_staged_stream = 32 * 1024 },
            .threads = true,
            .max_handlers = many,
            .client = .{ .stuck_reader = 0 },
            .config = .{ .stream_buffer = 2048, .connection_buffer = 16 * 1024 },
        });
        defer r.deinit();
        r.h.end(.client).read = false;
        var ids: [many]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&get, true);
        try r.until(&s.entered, many);
        // Until each has its share: whoever came first does not starve the last.
        const patience: harness.Watchdog = .start();
        while (true) {
            try r.within(&patience);
            if (!try r.turn()) std.Thread.yield() catch {};
            r.conn.gate.lock();
            defer r.conn.gate.unlock();
            try testing.expect(r.conn.staged_total <= most + many * server.min_share);
            for (r.conn.outs.items) |o| {
                try testing.expect(o.held <= 32 * 1024);
                // Nobody is told of less room than a share.
                if (o.held == 0) break;
            } else break;
        }
        try testing.expectEqual(@as(u32, 0), s.left.load(.acquire));
        try r.sound();
        // The client begins to read; the rest of each comes.
        r.h.end(.client).read = true;
        r.h.end(.client).slow = 1 << 20;
        try r.run();
        for (ids) |id| {
            try testing.expectEqual(@as(usize, answer), r.seen(id).body.items.len);
            try testing.expect(r.seen(id).ended);
        }
        try testing.expectEqual(@as(u32, 0), s.failed.load(.acquire));
        try r.empty();
    }
}

test "bodies nobody reads: the same" {
    inline for (both) |T| {
        const many = 40;
        const most = 64 * 1024;
        var s: Shared = .{};
        var r: Rig(T) = undefined;
        try r.init(.{
            .options = .{ .handler = handler, .context = &s, .stream_request = always, .max_unread = most, .max_unread_stream = 32 * 1024 },
            .threads = true,
            .max_handlers = many / 2, // the others wait with theirs
            .config = .{ .stream_buffer = 256 * 1024, .connection_buffer = 4 << 20 },
        });
        defer r.deinit();
        defer s.go.store(true, .release);
        const body: [50_000]u8 = @splat('b');
        var ids: [many]harness.StreamId = undefined;
        for (&ids) |*id| {
            id.* = try r.request(&post, false);
            try r.send(id.*, &body, true);
        }
        for (0..2000) |_| _ = try r.turn();
        try r.sound();
        {
            r.conn.gate.lock();
            defer r.conn.gate.unlock();
            try testing.expect(r.conn.unread_total <= most + many * server.min_share);
            // Over the other transport one stream held back holds up those behind it.
            if (T == StreamsTransport) {
                try testing.expect(r.conn.unread_total >= most);
                for (r.conn.jobs.values()) |*job| try testing.expect(job.owed >= server.min_share and job.owed <= 32 * 1024);
            }
        }
        s.go.store(true, .release);
        try r.run();
        for (ids) |id| {
            try testing.expectEqualStrings("50000", r.seen(id).body.items);
            try testing.expect(r.seen(id).ended);
        }
        try r.empty();
    }
}

test "what a quiet connection and a quiet stream hold" {
    inline for (both) |T| {
        var s: Shared = .{};
        defer s.opened.deinit(testing.allocator);
        var counting: bound.Counting = .{ .inner = testing.allocator };
        var r: Rig(T) = undefined;
        try r.init(.{
            .options = .{ .handler = handler, .context = &s, .on_detached = Shared.onDetached, .on_detached_ctx = &s },
            .gpa = counting.allocator(),
            .max_handlers = 100,
        });
        defer r.deinit();
        for (0..60) |_| _ = try r.request(&to("/ok"), true);
        try r.run();
        const quiet = counting.held;
        // The tables of the session and of `http.mux`, no blocks of requests that are over.
        try testing.expect(quiet <= 24 * 1024);
        for (0..60) |_| _ = try r.request(&to("/events"), true);
        try r.run();
        try testing.expectEqual(@as(usize, 60), s.streams.?.count());
        const open = counting.held;
        try testing.expect(open - quiet <= 60 * 1024);
        for (s.opened.items) |id| try s.streams.?.push(id, "data: x\n\n");
        try s.streams.?.flush();
        try r.run();
        // What was pushed left nothing behind.
        try testing.expectEqual(open, counting.held);
        for (s.opened.items) |id| s.streams.?.close(id);
        try r.run();
        try testing.expectEqual(@as(u32, 60), s.gone);
        try testing.expect(counting.held <= 24 * 1024);
        try testing.expect(r.conn.outs.capacity <= 16);
        try r.empty();
    }
}

test "streams that begin anew after refused early data end the handlers of the old ones" {
    const T = StreamsTransport;
    var s: Shared = .{};
    var r: Rig(T) = undefined;
    try r.init(.{ .options = .{ .handler = handler, .context = &s, .stream_request = always }, .threads = true });
    defer r.deinit();
    defer s.go.store(true, .release);
    const id = try r.request(&post, false);
    try r.until(&s.entered, 1);
    r.conn.session.handle(r.h.t(.server), .early_data_rejected, r.h.now);
    _ = r.drive();
    const o = r.conn.find(@backingInt(id)).?;
    try testing.expect(o.over and o.ended);
    // Its handler still runs: a stream with the same id has to wait for another connection.
    try testing.expectEqual(@as(usize, 1), r.conn.jobs.count());
    s.go.store(true, .release);
    try r.until(&s.left, 1);
    const patience: harness.Watchdog = .start();
    while (r.conn.outs.items.len != 0) {
        try r.within(&patience);
        _ = r.drive();
        std.Thread.yield() catch {};
    }
}

test "wipe: a response leaves nothing in the memory it gives back" {
    try testkit.wipespy.optimizedOnly();
    inline for (both) |T| for ([_]bool{ true, false }) |take| {
        var s: Shared = .{};
        defer s.opened.deinit(testing.allocator);
        var spy: testkit.WipeSpy = .{ .child = testing.allocator, .needle = secret };
        {
            var r: Rig(T) = undefined;
            try r.init(.{
                .options = .{ .handler = handler, .context = &s, .on_detached = Shared.onDetached, .on_detached_ctx = &s },
                .gpa = spy.allocator(),
                .config = .{ .stream_buffer = 600, .connection_buffer = 4096 },
            });
            defer r.deinit();
            r.h.end(.client).read = take;
            // Pushed, not written by a handler: what a handler writes is also in the buffers of
            // `http.mux`, which wipes those of requests only.
            const id = try r.request(&to("/events"), true);
            try r.run();
            const block: [40][secret.len]u8 = @splat(secret.*);
            for (0..5) |_| try s.streams.?.push(@backingInt(id), std.mem.asBytes(&block));
            if (take) s.streams.?.close(@backingInt(id)) else try s.streams.?.flush();
            try r.run();
            if (take) try testing.expect(r.seen(id).ended);
            // Not taken: the client gives it up with octets staged.
            if (!take) r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
            try r.run();
        }
        try testing.expect(spy.zero_frees > 0);
        try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    };
}
